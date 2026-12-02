"""
Pruebas de integracion del servidor Web local (hash_auditor/web_ui.py):

  - Sirve el Dashboard V3 HTML en GET /
  - Devuelve datos reales del sistema, benchmark y cuentas en GET /api/bootstrap
  - Ejecuta una auditoria REAL via POST /api/audit/start y entrega hallazgos +
    finalizacion en vivo a traves del stream SSE GET /api/events
  - Responde 400 ante modo invalido y 200 en POST /api/audit/stop
"""

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from hash_auditor.web_ui import crear_servidor_web

RAIZ = Path(__file__).resolve().parent.parent


class TestWebUIDashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="hash_auditor_webui_")
        cls.tmp_results = Path(cls._tmp.name)

        # Copiar metricas y hallazgos oficiales si existen para probar /api/bootstrap sin mutar results/
        for nombre in ("metricas_comparativas.csv", "hallazgos_detalle.csv"):
            src = RAIZ / "results" / nombre
            if src.exists():
                (cls.tmp_results / nombre).write_bytes(src.read_bytes())

        cls.server, cls.controller = crear_servidor_web(
            raiz_proyecto=RAIZ,
            host="127.0.0.1",
            port=0,  # puerto efimero libre
            resultados_dir=cls.tmp_results,
        )
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.controller.stop_current()
        cls.server.shutdown()
        cls.server.server_close()
        cls._tmp.cleanup()

    def _get(self, path: str) -> tuple[int, str, str]:
        with urllib.request.urlopen(f"{self.base_url}{path}", timeout=5) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")

    def _post_json(self, path: str, payload: dict) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_sirve_dashboard_html_v3(self):
        status, ctype, html = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        self.assertIn("ADCH-", html)
        self.assertIn("/api/events", html)

    def test_bootstrap_devuelve_sistema_benchmark_y_cuentas(self):
        status, ctype, raw = self._get("/api/bootstrap")
        self.assertEqual(status, 200)
        self.assertIn("application/json", ctype)
        data = json.loads(raw)

        self.assertIn("system", data)
        self.assertGreater(data["system"]["dictionary_words"], 100)
        self.assertGreater(data["system"]["total_candidates_normal"], 0)
        self.assertGreater(data["system"]["total_candidates_extendido"], data["system"]["total_candidates_normal"])
        self.assertGreater(len(data["accounts"]), 0)
        # results/ no se versiona: en un clon nuevo todavia no hay metricas.
        if (self.tmp_results / "metricas_comparativas.csv").exists():
            self.assertGreater(len(data["benchmark"]), 0)
        else:
            self.assertEqual(len(data["benchmark"]), 0)

    def test_auditoria_real_emite_eventos_sse(self):
        eventos: list[tuple[str, dict]] = []
        conectado = threading.Event()
        completado = threading.Event()

        def leer_sse():
            with urllib.request.urlopen(f"{self.base_url}/api/events", timeout=15) as resp:
                event_name = None
                for raw_line in resp:
                    linea = raw_line.decode("utf-8").strip()
                    if linea.startswith("event:"):
                        event_name = linea.split(":", 1)[1].strip()
                    elif linea.startswith("data:") and event_name:
                        payload = json.loads(linea.split(":", 1)[1].strip())
                        eventos.append((event_name, payload))
                        if event_name == "connected":
                            conectado.set()
                        elif event_name in ("audit_complete", "audit_error"):
                            completado.set()
                            break

        t_sse = threading.Thread(target=leer_sse, daemon=True)
        t_sse.start()
        self.assertTrue(conectado.wait(timeout=3.0), "No se conecto el stream SSE")

        status, resp_data = self._post_json(
            "/api/audit/start",
            {"modo": "hilos", "workers": 2, "algoritmo": "sha256", "extendido": False, "early_stop": True},
        )
        self.assertEqual(status, 200)
        self.assertTrue(resp_data["ok"])
        self.assertTrue(completado.wait(timeout=15.0), "No llego audit_complete por SSE")

        nombres = [e[0] for e in eventos]
        self.assertIn("audit_start", nombres)
        self.assertIn("finding", nombres)
        self.assertIn("audit_complete", nombres)

        final = dict(eventos)["audit_complete"]
        self.assertEqual(final["descifrados"], final["total_objetivos"])
        self.assertFalse(final["cancelled"])

    def test_modo_invalido_devuelve_400(self):
        req = urllib.request.Request(
            f"{self.base_url}/api/audit/start",
            data=json.dumps({"modo": "cuantico"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 400)
        ctx.exception.close()

    def test_stop_sin_ejecucion_responde_ok(self):
        status, data = self._post_json("/api/audit/stop", {})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])


if __name__ == "__main__":
    unittest.main()
