"""
web_ui.py
---------
Servidor Web local (100% biblioteca estandar de Python, RNF-01) para el
Dashboard V3 de ADCH-GILgamesh.

Expone la interfaz visual (`hash_auditor/web_static/dashboard.html`) y una
API REST + Server-Sent Events (SSE) conectada directamente a los tres
motores reales del sistema (`AuditorSecuencial`, `AuditorHilos`,
`AuditorProcesos`), sin dependencias externas.

Endpoints:
  GET  /                     -> Interfaz HTML del Dashboard V3
  GET  /api/bootstrap        -> Info del sistema, metricas oficiales y matriz de cuentas
  GET  /api/events           -> Stream SSE en tiempo real (hallazgos, progreso, fin)
  POST /api/audit/start      -> Lanza una auditoria real en un hilo de control
  POST /api/audit/stop       -> Activa el Event de cancelacion limpia
  POST /api/benchmark/start  -> Ejecuta un benchmark comparativo real y refresca results/
"""

from __future__ import annotations

import csv
import json
import os
import queue
import sys
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlparse

from .auditors import AuditorHilos, AuditorProcesos, AuditorSecuencial
from .charts import generar_graficas
from .dataset_generator import (
    RegistroObjetivo,
    cargar_objetivos,
    generar_dataset,
)
from .dictionary import (
    DEFAULT_TAM_LOTE_PALABRAS,
    SIMBOLOS,
    _sufijos_numericos,
    cargar_diccionario,
    variantes_de_capitalizacion,
)
from .hash_engine import algoritmos_soportados, normalizar_algoritmo
from .metrics import construir_tabla_metricas
from .report_generator import (
    exportar_hallazgos_csv,
    exportar_metricas_csv,
    generar_reporte_markdown,
)

PACKAGE_DIR = Path(__file__).resolve().parent
TEMPLATE_PATH = PACKAGE_DIR / "web_static" / "dashboard.html"


def _conteo_exacto_candidatos(palabras: Sequence[str], incluir_extendido: bool) -> int:
    """Calcula el numero EXACTO de candidatos (descontando palabras numericas sin 3 capitalizaciones)."""
    num_sufijos = len(_sufijos_numericos(incluir_extendido))
    num_simbolos = len(SIMBOLOS)
    por_variante = 1 + num_simbolos + num_sufijos + (num_sufijos * num_simbolos)
    total_variantes = sum(len(variantes_de_capitalizacion(p)) for p in palabras)
    return total_variantes * por_variante


def _clasificar_nivel_password(password: str, palabras_base_set: set[str]) -> str:
    """Clasifica una contraseña recuperada como DEBIL (diccionario puro) o MEDIA (mutacion)."""
    if password in palabras_base_set or password.lower() in palabras_base_set:
        return "DEBIL"
    return "MEDIA"


def _parsear_fila_benchmark(row: Dict[str, str]) -> Dict[str, Any]:
    etiqueta = row["configuracion"].strip()
    n = int(row["trabajadores"])
    et_low = etiqueta.lower()
    if et_low.startswith("secuencial"):
        motor = "secuencial"
        short = "Sec (N=1)"
        label = "Secuencial"
        row_id = "seq-1"
    elif et_low.startswith("hilos"):
        motor = "hilos"
        short = f"Hilos N={n}"
        label = f"Hilos (N={n})"
        row_id = f"thr-{n}"
    else:
        motor = "procesos"
        short = f"Proc N={n}"
        label = f"Procesos (N={n})"
        row_id = f"prc-{n}"

    return {
        "id": row_id,
        "label": label,
        "short": short,
        "motor": motor,
        "workers": n,
        "tiempo": round(float(row["tiempo_seg"]), 4),
        "descifrados": int(row["descifrados"]),
        "total_objetivos": int(row["total_objetivos"]),
        "candidatos": int(row["hashes_evaluados"]),
        "throughput": round(float(row["throughput_h_s"]), 1),
        "speedup": round(float(row["speedup"]), 2),
        "eficiencia": round(float(row["eficiencia_pct"]), 1),
    }


class WebAuditController:
    """Controlador thread-safe del servidor web y sus suscripciones SSE."""

    def __init__(
        self,
        raiz_proyecto: Path,
        diccionario_path: Optional[Path] = None,
        objetivos_path: Optional[Path] = None,
        resultados_dir: Optional[Path] = None,
    ) -> None:
        self.raiz = Path(raiz_proyecto).resolve()
        self.diccionario_path = Path(diccionario_path) if diccionario_path else self.raiz / "data" / "diccionario_base.txt"
        self.objetivos_path = Path(objetivos_path) if objetivos_path else self.raiz / "data" / "hashes_objetivo.csv"
        self.resultados_dir = Path(resultados_dir) if resultados_dir else self.raiz / "results"
        self.resultados_dir.mkdir(parents=True, exist_ok=True)

        self.palabras = cargar_diccionario(self.diccionario_path)
        self.palabras_base_set = {p.lower() for p in self.palabras}
        self.total_candidatos_normal = _conteo_exacto_candidatos(self.palabras, False)
        self.total_candidatos_extendido = _conteo_exacto_candidatos(self.palabras, True)

        self._lock = threading.Lock()
        self._running = False
        self._running_kind: Optional[str] = None
        self._cancel_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None

        self._subs_lock = threading.Lock()
        self._subscribers: List["queue.Queue[tuple[str, dict]]"] = []

        self._last_accounts_matrix: List[Dict[str, Any]] = self._cargar_matriz_inicial()
        self._last_matrix_meta: Dict[str, Any] = {
            "source": self.objetivos_path.name if self.objetivos_path.exists() else "dataset sintetico",
            "algoritmo": "sha256",
        }

    # ------------------------------------------------------------------
    # SSE pub/sub
    # ------------------------------------------------------------------
    def subscribe(self) -> "queue.Queue[tuple[str, dict]]":
        q: "queue.Queue[tuple[str, dict]]" = queue.Queue(maxsize=256)
        with self._subs_lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: "queue.Queue[tuple[str, dict]]") -> None:
        with self._subs_lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def broadcast(self, event: str, data: Dict[str, Any]) -> None:
        with self._subs_lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait((event, data))
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait((event, data))
                except queue.Empty:
                    pass

    # ------------------------------------------------------------------
    # Lectura de datos reales del disco
    # ------------------------------------------------------------------
    def cargar_benchmark_oficial(self) -> List[Dict[str, Any]]:
        ruta = self.resultados_dir / "metricas_comparativas.csv"
        if not ruta.exists():
            return []
        filas: List[Dict[str, Any]] = []
        with ruta.open("r", newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                try:
                    filas.append(_parsear_fila_benchmark(row))
                except (KeyError, ValueError):
                    continue
        return filas

    def _cargar_matriz_inicial(self) -> List[Dict[str, Any]]:
        """Cruza data/hashes_objetivo.csv con results/hallazgos_detalle.csv."""
        if not self.objetivos_path.exists():
            return []
        try:
            objetivos = cargar_objetivos(self.objetivos_path)
        except Exception:
            return []

        hallazgos_por_usuario: Dict[str, Dict[str, str]] = {}
        ruta_hallazgos = self.resultados_dir / "hallazgos_detalle.csv"
        if ruta_hallazgos.exists():
            with ruta_hallazgos.open("r", newline="", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    hallazgos_por_usuario[row["usuario_id"]] = row

        return self._construir_matriz_cuentas(objetivos, hallazgos_por_usuario)

    def _construir_matriz_cuentas(
        self,
        objetivos: Sequence[RegistroObjetivo],
        hallazgos_por_usuario: Dict[str, Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        cuentas: List[Dict[str, Any]] = []
        for obj in objetivos:
            h_info = hallazgos_por_usuario.get(obj.usuario_id)
            if h_info:
                pwd = str(h_info["password"])
                level = _clasificar_nivel_password(pwd, self.palabras_base_set)
                cuentas.append(
                    {
                        "user": obj.usuario_id,
                        "pass": pwd,
                        "level": level,
                        "hash": obj.hash[:16],
                        "algoritmo": obj.algoritmo.upper(),
                        "worker": str(h_info.get("trabajador", "")),
                    }
                )
            else:
                cuentas.append(
                    {
                        "user": obj.usuario_id,
                        "pass": "••••••••••••••",
                        "level": "SEGURA",
                        "hash": obj.hash[:16],
                        "algoritmo": obj.algoritmo.upper(),
                        "worker": "",
                    }
                )
        return cuentas

    def get_bootstrap_payload(self) -> Dict[str, Any]:
        with self._lock:
            running = self._running
            running_kind = self._running_kind

        return {
            "system": {
                "python_version": f"{sys.version_info.major}.{sys.version_info.minor}",
                "cpu_count": os.cpu_count() or 1,
                "dictionary_words": len(self.palabras),
                "total_candidates_normal": self.total_candidatos_normal,
                "total_candidates_extendido": self.total_candidatos_extendido,
                "algoritmos": algoritmos_soportados(),
                "running": running,
                "running_kind": running_kind,
            },
            "benchmark": self.cargar_benchmark_oficial(),
            "accounts": self._last_accounts_matrix,
            "accounts_meta": self._last_matrix_meta,
        }

    # ------------------------------------------------------------------
    # Ejecucion real de auditoria
    # ------------------------------------------------------------------
    def _resolver_objetivos(
        self,
        algoritmo: str,
        incluir_extendido: bool,
        early_stop_demo: bool,
    ) -> tuple[List[RegistroObjetivo], str]:
        if early_stop_demo:
            # Escenario 100% descifrable para disparar stop_event.set() (RF-10)
            distribucion = (
                {"debil": 0.50, "media": 0.50, "fuerte": 0.0}
                if incluir_extendido
                else {"debil": 1.0, "media": 0.0, "fuerte": 0.0}
            )
            objetivos, _ = generar_dataset(
                n=12,
                algoritmo=algoritmo,
                diccionario_path=self.diccionario_path,
                seed=42,
                distribucion=distribucion,
            )
            etiqueta = f"escenario 100% descifrable ({algoritmo.upper()}, 12 cuentas)"
            return objetivos, etiqueta

        # Si el archivo principal existe y coincide en algoritmo, usarlo directamente
        if self.objetivos_path.exists():
            try:
                objetivos = cargar_objetivos(self.objetivos_path)
                if {o.algoritmo for o in objetivos} == {algoritmo}:
                    return objetivos, str(self.objetivos_path.relative_to(self.raiz)).replace("\\", "/")
            except Exception:
                pass

        # Si el usuario cambio de algoritmo (p.ej. md5 o sha512), generar dataset reproducible al vuelo
        objetivos, _ = generar_dataset(
            n=20,
            algoritmo=algoritmo,
            diccionario_path=self.diccionario_path,
            seed=42,
        )
        return objetivos, f"dataset sintetico ({algoritmo.upper()}, seed=42, 20 cuentas)"

    def start_audit(self, params: Dict[str, Any]) -> Dict[str, Any]:
        modo = str(params.get("modo", "procesos")).strip().lower()
        if modo == "paralelo":
            modo = "procesos"
        if modo not in ("secuencial", "hilos", "procesos"):
            raise ValueError(f"Modo no soportado: {modo}")

        algoritmo = normalizar_algoritmo(str(params.get("algoritmo", "sha256")))
        workers = 1 if modo == "secuencial" else int(params.get("workers", 4))
        if workers < 1 or workers > 16:
            raise ValueError("workers debe estar entre 1 y 16")

        incluir_extendido = bool(params.get("extendido", False))
        early_stop_demo = bool(params.get("early_stop", False))

        with self._lock:
            if self._running:
                raise RuntimeError("Ya hay una ejecucion en curso. Detenla antes de iniciar otra.")
            self._running = True
            self._running_kind = "audit"
            self._cancel_event.clear()

        objetivos, fuente = self._resolver_objetivos(algoritmo, incluir_extendido, early_stop_demo)
        total_candidatos = (
            self.total_candidatos_extendido if incluir_extendido else self.total_candidatos_normal
        )

        self._worker_thread = threading.Thread(
            target=self._run_audit_thread,
            name="web-audit-runner",
            args=(modo, workers, algoritmo, incluir_extendido, early_stop_demo, objetivos, fuente, total_candidatos),
            daemon=True,
        )
        self._worker_thread.start()

        return {
            "ok": True,
            "modo": modo,
            "workers": workers,
            "algoritmo": algoritmo,
            "extendido": incluir_extendido,
            "early_stop": early_stop_demo,
            "total_objetivos": len(objetivos),
            "total_candidatos": total_candidatos,
            "source": fuente,
        }

    def _run_audit_thread(
        self,
        modo: str,
        workers: int,
        algoritmo: str,
        incluir_extendido: bool,
        early_stop_demo: bool,
        objetivos: List[RegistroObjetivo],
        fuente: str,
        total_candidatos: int,
    ) -> None:
        hash_por_usuario = {obj.usuario_id: obj.hash for obj in objetivos}
        total_objetivos = len(objetivos)
        worker_hits: Dict[str, int] = {}
        finding_index = 0
        state_lock = threading.Lock()

        self.broadcast(
            "audit_start",
            {
                "modo": modo,
                "workers": workers,
                "algoritmo": algoritmo,
                "extendido": incluir_extendido,
                "early_stop": early_stop_demo,
                "total_objetivos": total_objetivos,
                "total_candidatos": total_candidatos,
                "dictionary_words": len(self.palabras),
                "source": fuente,
            },
        )

        def on_hallazgo(usuario_id: str, password: str, trabajador: str, tiempo_rel: float) -> None:
            nonlocal finding_index
            with state_lock:
                finding_index += 1
                idx = finding_index
                worker_hits[trabajador] = worker_hits.get(trabajador, 0) + 1
                hits_snapshot = dict(worker_hits)

            level = _clasificar_nivel_password(password, self.palabras_base_set)
            h_full = hash_por_usuario.get(usuario_id, "")
            self.broadcast(
                "finding",
                {
                    "index": idx,
                    "usuario_id": usuario_id,
                    "password": password,
                    "level": level,
                    "hash": h_full[:16],
                    "trabajador": trabajador,
                    "tiempo_seg": round(tiempo_rel, 4),
                    "total_objetivos": total_objetivos,
                    "worker_hits": hits_snapshot,
                },
            )

        def on_progress(evaluados: int, qsize: int, descifrados: int, elapsed: float) -> None:
            with state_lock:
                hits_snapshot = dict(worker_hits)
            throughput = (evaluados / elapsed) if elapsed > 0.001 else 0.0
            self.broadcast(
                "progress",
                {
                    "evaluados": evaluados,
                    "total_candidatos": total_candidatos,
                    "queue_size": qsize,
                    "descifrados": descifrados,
                    "total_objetivos": total_objetivos,
                    "elapsed_seg": round(elapsed, 4),
                    "throughput": round(throughput, 1),
                    "worker_hits": hits_snapshot,
                },
            )

        try:
            bitacora_path = self.resultados_dir / f"bitacora_ui_{modo}.log"
            if modo == "secuencial":
                auditor = AuditorSecuencial(
                    self.palabras,
                    algoritmo,
                    incluir_extendido,
                    on_hallazgo=on_hallazgo,
                    on_progress=on_progress,
                    external_stop_event=self._cancel_event,
                )
            elif modo == "hilos":
                auditor = AuditorHilos(
                    self.palabras,
                    algoritmo,
                    workers,
                    incluir_extendido,
                    DEFAULT_TAM_LOTE_PALABRAS,
                    bitacora_path,
                    on_hallazgo=on_hallazgo,
                    on_progress=on_progress,
                    external_stop_event=self._cancel_event,
                )
            else:
                auditor = AuditorProcesos(
                    self.palabras,
                    algoritmo,
                    workers,
                    incluir_extendido,
                    DEFAULT_TAM_LOTE_PALABRAS,
                    bitacora_path,
                    on_hallazgo=on_hallazgo,
                    on_progress=on_progress,
                    external_stop_event=self._cancel_event,
                )

            resultado = auditor.ejecutar(objetivos)
            cancelled = self._cancel_event.is_set()
            early_stopped = (not cancelled) and (resultado.descifrados >= resultado.total_objetivos) and (
                resultado.candidatos_evaluados < total_candidatos
            )

            hallazgos_map = {
                h.usuario_id: {"password": h.password, "trabajador": h.trabajador}
                for h in resultado.hallazgos
            }
            matriz = self._construir_matriz_cuentas(objetivos, hallazgos_map)
            self._last_accounts_matrix = matriz
            self._last_matrix_meta = {"source": fuente, "algoritmo": algoritmo}

            # Recontar hits finales exactos por worker
            final_hits: Dict[str, int] = {}
            for h in resultado.hallazgos:
                final_hits[h.trabajador] = final_hits.get(h.trabajador, 0) + 1

            self.broadcast(
                "audit_complete",
                {
                    "modo": resultado.modo,
                    "workers": resultado.num_trabajadores,
                    "algoritmo": resultado.algoritmo,
                    "tiempo_total_seg": round(resultado.tiempo_total_seg, 4),
                    "candidatos_evaluados": resultado.candidatos_evaluados,
                    "total_candidatos": total_candidatos,
                    "descifrados": resultado.descifrados,
                    "total_objetivos": resultado.total_objetivos,
                    "throughput": round(resultado.throughput_hashes_seg, 1),
                    "early_stopped": early_stopped,
                    "cancelled": cancelled,
                    "worker_hits": final_hits,
                    "accounts": matriz,
                    "accounts_meta": self._last_matrix_meta,
                },
            )
        except Exception as exc:
            self.broadcast("audit_error", {"error": str(exc)})
        finally:
            with self._lock:
                self._running = False
                self._running_kind = None

    # ------------------------------------------------------------------
    # Benchmark real desde la pestaña 2
    # ------------------------------------------------------------------
    def start_benchmark(self, params: Dict[str, Any]) -> Dict[str, Any]:
        algoritmo = normalizar_algoritmo(str(params.get("algoritmo", "sha256")))
        incluir_extendido = bool(params.get("extendido", False))
        workers_list = params.get("workers", [1, 2, 4, 8])
        workers_list = [int(w) for w in workers_list if int(w) >= 1]
        if not workers_list:
            workers_list = [1, 2, 4, 8]

        with self._lock:
            if self._running:
                raise RuntimeError("Ya hay una ejecucion en curso. Detenla antes de iniciar el benchmark.")
            self._running = True
            self._running_kind = "benchmark"
            self._cancel_event.clear()

        objetivos, fuente = self._resolver_objetivos(algoritmo, incluir_extendido, False)
        self._worker_thread = threading.Thread(
            target=self._run_benchmark_thread,
            name="web-benchmark-runner",
            args=(algoritmo, incluir_extendido, workers_list, objetivos, fuente),
            daemon=True,
        )
        self._worker_thread.start()
        return {"ok": True, "algoritmo": algoritmo, "extendido": incluir_extendido, "workers": workers_list}

    def _run_benchmark_thread(
        self,
        algoritmo: str,
        incluir_extendido: bool,
        workers_list: List[int],
        objetivos: List[RegistroObjetivo],
        fuente: str,
    ) -> None:
        total_steps = 1 + 2 * len(workers_list)
        step = 0
        resultados = []
        try:
            self.broadcast(
                "benchmark_start",
                {
                    "algoritmo": algoritmo,
                    "extendido": incluir_extendido,
                    "total_steps": total_steps,
                    "source": fuente,
                },
            )

            # 1) Secuencial
            step += 1
            self.broadcast("benchmark_progress", {"step": step, "total_steps": total_steps, "label": "secuencial"})
            res_sec = AuditorSecuencial(
                self.palabras, algoritmo, incluir_extendido, external_stop_event=self._cancel_event
            ).ejecutar(objetivos)
            if self._cancel_event.is_set():
                self.broadcast("benchmark_cancelled", {"message": "Benchmark detenido por el usuario."})
                return
            resultados.append(res_sec)

            # 2) Hilos
            for n in workers_list:
                if self._cancel_event.is_set():
                    self.broadcast("benchmark_cancelled", {"message": "Benchmark detenido por el usuario."})
                    return
                step += 1
                self.broadcast("benchmark_progress", {"step": step, "total_steps": total_steps, "label": f"hilos (N={n})"})
                res = AuditorHilos(
                    self.palabras, algoritmo, n, incluir_extendido, DEFAULT_TAM_LOTE_PALABRAS,
                    self.resultados_dir / f"bitacora_hilos_w{n}.log",
                    external_stop_event=self._cancel_event,
                ).ejecutar(objetivos)
                resultados.append(res)

            # 3) Procesos
            for n in workers_list:
                if self._cancel_event.is_set():
                    self.broadcast("benchmark_cancelled", {"message": "Benchmark detenido por el usuario."})
                    return
                step += 1
                self.broadcast("benchmark_progress", {"step": step, "total_steps": total_steps, "label": f"procesos (N={n})"})
                res = AuditorProcesos(
                    self.palabras, algoritmo, n, incluir_extendido, DEFAULT_TAM_LOTE_PALABRAS,
                    self.resultados_dir / f"bitacora_procesos_w{n}.log",
                    external_stop_event=self._cancel_event,
                ).ejecutar(objetivos)
                resultados.append(res)

            if self._cancel_event.is_set():
                self.broadcast("benchmark_cancelled", {"message": "Benchmark detenido por el usuario."})
                return

            filas = construir_tabla_metricas(resultados)
            candidatos_proc = [r for r in resultados if r.modo == "procesos"]
            mejor = max(candidatos_proc, key=lambda r: (r.descifrados, r.num_trabajadores))

            generar_reporte_markdown(mejor, filas, self.resultados_dir / "reporte_vulnerabilidad.md", algoritmo)
            exportar_hallazgos_csv(mejor, self.resultados_dir / "hallazgos_detalle.csv")
            exportar_metricas_csv(filas, self.resultados_dir / "metricas_comparativas.csv")
            generar_graficas(filas, self.resultados_dir / "graficas")

            hallazgos_map = {h.usuario_id: {"password": h.password, "trabajador": h.trabajador} for h in mejor.hallazgos}
            matriz = self._construir_matriz_cuentas(objetivos, hallazgos_map)
            self._last_accounts_matrix = matriz
            self._last_matrix_meta = {"source": fuente, "algoritmo": algoritmo}

            self.broadcast(
                "benchmark_complete",
                {
                    "benchmark": self.cargar_benchmark_oficial(),
                    "accounts": matriz,
                    "accounts_meta": self._last_matrix_meta,
                },
            )
        except Exception as exc:
            self.broadcast("audit_error", {"error": str(exc)})
        finally:
            with self._lock:
                self._running = False
                self._running_kind = None

    def stop_current(self) -> Dict[str, Any]:
        with self._lock:
            was_running = self._running
            if was_running:
                self._cancel_event.set()
        return {"ok": True, "was_running": was_running}


def _crear_handler(controller: WebAuditController, template_path: Path):
    class DashboardRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            # Silenciar logs HTTP ruidosos en consola durante la demo
            pass

        def _send_json(self, payload: Dict[str, Any], status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html: str) -> None:
            body = html.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path

            if path in ("/", "/index.html"):
                if not template_path.exists():
                    self._send_json({"error": f"Plantilla no encontrada: {template_path}"}, HTTPStatus.NOT_FOUND)
                    return
                self._send_html(template_path.read_text(encoding="utf-8"))
                return

            if path == "/api/bootstrap":
                self._send_json(controller.get_bootstrap_payload())
                return

            if path == "/api/events":
                self._handle_sse()
                return

            self._send_json({"error": f"Ruta no encontrada: {path}"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                body = self._read_json_body()
            except json.JSONDecodeError:
                self._send_json({"error": "JSON invalido en el cuerpo de la peticion."}, HTTPStatus.BAD_REQUEST)
                return

            try:
                if path == "/api/audit/start":
                    self._send_json(controller.start_audit(body))
                    return
                if path == "/api/audit/stop":
                    self._send_json(controller.stop_current())
                    return
                if path == "/api/benchmark/start":
                    self._send_json(controller.start_benchmark(body))
                    return
            except RuntimeError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.CONFLICT)
                return
            except ValueError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            except Exception as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            self._send_json({"error": f"Ruta no encontrada: {path}"}, HTTPStatus.NOT_FOUND)

        def _handle_sse(self) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            sub_queue = controller.subscribe()
            try:
                # Evento inicial de saludo para confirmar conexion SSE
                hello = f"event: connected\ndata: {json.dumps({'ok': True})}\n\n".encode("utf-8")
                self.wfile.write(hello)
                self.wfile.flush()

                while True:
                    try:
                        event_name, payload = sub_queue.get(timeout=15.0)
                        msg = (
                            f"event: {event_name}\n"
                            f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
                        ).encode("utf-8")
                        self.wfile.write(msg)
                        self.wfile.flush()
                    except queue.Empty:
                        # Heartbeat SSE para detectar desconexion sin bloquear cierre
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass
            finally:
                controller.unsubscribe(sub_queue)

    return DashboardRequestHandler


def crear_servidor_web(
    raiz_proyecto: Path,
    host: str = "127.0.0.1",
    port: int = 8000,
    diccionario_path: Optional[Path] = None,
    objetivos_path: Optional[Path] = None,
    resultados_dir: Optional[Path] = None,
) -> tuple[ThreadingHTTPServer, WebAuditController]:
    """Crea (sin bloquear) el servidor HTTP y su controlador. Util para tests y CLI."""
    controller = WebAuditController(
        raiz_proyecto=raiz_proyecto,
        diccionario_path=diccionario_path,
        objetivos_path=objetivos_path,
        resultados_dir=resultados_dir,
    )
    handler_cls = _crear_handler(controller, TEMPLATE_PATH)
    server = ThreadingHTTPServer((host, port), handler_cls)
    server.daemon_threads = True
    return server, controller


def iniciar_servidor_web(
    raiz_proyecto: Path,
    host: str = "127.0.0.1",
    port: int = 8000,
    abrir_navegador: bool = True,
    diccionario_path: Optional[Path] = None,
    objetivos_path: Optional[Path] = None,
    resultados_dir: Optional[Path] = None,
) -> None:
    """Inicia el Dashboard Web V3 en `http://<host>:<port>` hasta recibir Ctrl+C."""
    server, controller = crear_servidor_web(
        raiz_proyecto=raiz_proyecto,
        host=host,
        port=port,
        diccionario_path=diccionario_path,
        objetivos_path=objetivos_path,
        resultados_dir=resultados_dir,
    )
    actual_host, actual_port = server.server_address[:2]
    url = f"http://{actual_host}:{actual_port}"
    print("=" * 68)
    print("ADCH-GILgamesh · Dashboard Web Local (Python stdlib, sin dependencias)")
    print("=" * 68)
    print(f"  URL local : {url}")
    print(f"  Motores   : Secuencial | Hilos (GIL) | Procesos (Multicore)")
    print(f"  Controles : Ctrl+C para detener el servidor")
    print("=" * 68)

    if abrir_navegador:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        print("\nDeteniendo servidor web...")
        controller.stop_current()
    finally:
        server.shutdown()
        server.server_close()
