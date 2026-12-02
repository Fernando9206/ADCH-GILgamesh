# Auditor y Descifrador Concurrente de Contraseñas / Hashes

**Proyecto Final — Programación Paralela y Concurrente**

Herramienta de auditoría de seguridad que evalúa la robustez de contraseñas
almacenadas como hashes (MD5, SHA-256, SHA-512) mediante un ataque de
diccionario híbrido (diccionario base + mutaciones de mayúsculas, sufijos
numéricos y símbolos), comparando **tres motores de ejecución**:
secuencial, concurrente con **hilos** (`threading`) y paralelo con
**procesos** (`multiprocessing`) — con métricas de desempeño (Speedup,
Eficiencia, Throughput) y gráficas SVG listas para el informe.

> **Uso previsto:** auditoría educativa/defensiva sobre hashes generados por
> el propio sistema (`generate-dataset`), o sobre un archivo CSV/TXT de
> hashes que el equipo controla. No está pensado ni debe usarse contra
> credenciales de terceros sin autorización.

Desarrollado **100% con bibliotecas estándar de Python** (`hashlib`,
`multiprocessing`, `threading`, `queue`, `time`, `csv`, `argparse`,
`random`, `unittest`) — sin dependencias externas (RNF-01).

## Inicio rápido

Solo necesitas Python 3.10 o superior (no hay que instalar paquetes).

```powershell
git clone https://github.com/Fernando9206/ADCH-GILgamesh.git
cd ADCH-GILgamesh
python main.py ui
```

El último comando abre el dashboard en el navegador
(`http://127.0.0.1:8000`). Se detiene con `Ctrl+C`.

La carpeta `results/` no viene en el repositorio: se crea sola al ejecutar el
programa. Por eso, la primera vez el dashboard no muestra métricas guardadas;
aparecen después de ejecutar un benchmark.

---

## 1. Estructura del proyecto

```
ADCH-GILgamesh/
├── main.py                        # CLI principal (generate-dataset / audit / benchmark / ui)
├── hash_auditor/
│   ├── hash_engine.py              # Motor multi-algoritmo + autodeteccion (RF-07)
│   ├── dictionary.py               # Diccionario base + motor de mutaciones (RF-03)
│   ├── dataset_generator.py        # Datasets sinteticos + carga CSV/TXT (RF-01, RF-02)
│   ├── sequential_auditor.py       # Auditor secuencial (linea base) (RF-04)
│   ├── threaded_auditor.py         # Auditor concurrente con `threading`
│   ├── parallel_auditor.py         # Auditor paralelo con `multiprocessing`: Queue/Lock/Event
│   ├── auditors.py                 # Fachada POO: BaseAuditor + 3 subclases (RNF-05)
│   ├── metrics.py                  # Speedup, eficiencia, throughput (RF-11, RF-12)
│   ├── charts.py                   # Graficas SVG sin dependencias externas
│   ├── report_generator.py         # Reporte de vulnerabilidad (RF-13)
│   ├── web_ui.py                   # Servidor local del dashboard (HTTP + SSE)
│   └── web_static/dashboard.html   # Interfaz visual del dashboard
├── tests/                          # Suite de pruebas automatizadas (unittest)
├── data/
│   ├── diccionario_base.txt        # ~340 contraseñas/palabras comunes
│   └── hashes_objetivo.csv         # Dataset de ejemplo ya generado
└── results/                        # Se genera al ejecutar (no se sube a Git)
```

## 2. Requisitos

- Python 3.10+ (probado con Python 3.14 en Windows 11).
- Sin dependencias de terceros — no se necesita `pip install` nada.

## 3. Cómo ejecutarlo (PowerShell, desde la carpeta del proyecto)

### 3.1 Generar un dataset sintético de auditoría (RF-02)

```powershell
python main.py generate-dataset --n 20 --algoritmo sha256
```

Genera `data/hashes_objetivo.csv` (lo único que "recibe" el sistema, RF-01)
y `results/referencia_verificacion.csv` (contraseñas en claro + nivel de
complejidad, **solo para que el equipo valide los resultados**; el motor de
auditoría nunca lee este archivo).

También se puede usar un archivo `.txt` plano (una linea por hash, con o
sin `usuario_id:` al inicio) — el algoritmo se **autodetecta** por la
longitud del hash (RF-07):

```
usuario_juan:5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d
8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92
```

### 3.2 Auditoría rápida (demo en vivo, modo normal)

```powershell
python main.py audit --modo procesos --workers 4 --objetivos data\hashes_objetivo.csv --algoritmo sha256
```

En modo normal (sin `--extendido`) el espacio de búsqueda es pequeño
(~150 mil candidatos) y la auditoría termina en 1-2 segundos — ideal para
mostrar en vivo durante la presentación oral. Cambiar `--modo procesos`
por `--modo hilos` ejecuta exactamente la misma arquitectura pero con
`threading` en lugar de `multiprocessing` — útil para comparar.

### 3.3 Auditoría exhaustiva (`--extendido`)

```powershell
python main.py audit --modo procesos --workers 4 --objetivos data\hashes_objetivo.csv --algoritmo sha256 --extendido
```

Activa sufijos numéricos de hasta 3-4 dígitos y años (1990-2029): varios
millones de candidatos. Recupera también las contraseñas de complejidad
"media" que el modo normal no alcanza a cubrir.

### 3.4 Benchmark comparativo completo (secuencial + hilos + procesos, 1/2/4/8)

```powershell
python main.py benchmark --algoritmo sha256 --objetivos data\hashes_objetivo.csv --extendido --workers 1 2 4 8
```

Ejecuta la línea base secuencial, luego **hilos** (1,2,4,8) y luego
**procesos** (1,2,4,8), calcula la tabla comparativa completa
(Speedup/Eficiencia/Throughput) e imprime en consola una comparación
explícita del efecto del GIL. Genera:

- `results/reporte_vulnerabilidad.md` — reporte de vulnerabilidades (RF-13).
- `results/metricas_comparativas.csv` — tabla de métricas en CSV.
- `results/hallazgos_detalle.csv` — detalle de credenciales recuperadas.
- `results/graficas/*.svg` — gráficas de Speedup, Eficiencia y Tiempo listas para el informe/presentación.
- `results/bitacora_<modo>_w<N>.log` — bitácora compartida de cada corrida.

Agregar `--sin-hilos` omite las corridas de `threading` (solo secuencial + procesos, más rápido de ejecutar).

> Nota: con `--extendido` el benchmark completo puede tardar uno o dos
> minutos según el hardware, ya que evalúa el espacio de búsqueda ampliado
> en 9 configuraciones distintas. Es la corrida "oficial" que se
> recomienda incluir en el documento técnico y capturar para la
> presentación.

### 3.5 Ejecutar la suite de pruebas automatizadas

```powershell
python -m unittest discover -s tests -v
```

Incluye pruebas de: motor de hashes (los 3 algoritmos), reproducibilidad
por `seed`, equivalencia de resultados entre los 3 motores, parada
temprana (RF-10 — verifica que el `Event` detenga a los trabajadores
mucho antes de agotar el espacio de búsqueda), integridad concurrente
(RNF-02 — ningún hallazgo se pierde, incluso con contraseñas duplicadas
entre usuarios) y el servidor del Dashboard Web + SSE.

### 3.6 Iniciar el Dashboard Web local (Interfaz Visual)

```powershell
python main.py ui
```

Levanta un servidor HTTP local (`http://127.0.0.1:8000`) usando **100%
bibliotecas estándar de Python** (`http.server`, `threading`, `json`,
Server-Sent Events) y abre automáticamente el navegador con las 3 vistas:

1. **Pipeline en Vivo:** configuración de motor (`secuencial` / `hilos` /
   `procesos`), trabajadores (`1/2/4/8`), algoritmo (`MD5`/`SHA-256`/`SHA-512`),
   alcance (`rápido`/`extendido`), escenario 100% descifrable (*early
   stopping*), monitor IPC en tiempo real, bitácora y tabla de hallazgos.
2. **Benchmark (GIL vs. Procesos):** gráficas interactivas de las métricas
   oficiales y botón para lanzar un benchmark real desde el navegador.
3. **Matriz de Vulnerabilidad:** distribución de riesgo en vivo por cuenta.

Opciones útiles: `--port 8080` para cambiar de puerto y `--no-browser` si
no deseas abrir el navegador automáticamente.

## 4. Interpretación de resultados

- **Speedup** = tiempo secuencial / tiempo paralelo. **Eficiencia** =
  Speedup / número de trabajadores.
- Los **hilos** (`threading`) casi no mejoran el tiempo frente al modo
  secuencial: el *Global Interpreter Lock* (GIL) de Python limita el
  paralelismo en tareas que consumen CPU, como esta.
- Los **procesos** (`multiprocessing`) sí reducen el tiempo en búsquedas
  grandes, aunque no de forma lineal: crear procesos y comunicarlos tiene un
  costo, y en búsquedas pequeñas puede pesar más que la ganancia.

Las contraseñas de nivel "fuerte" (aleatorias, 16 caracteres) **no se
recuperan nunca**: están deliberadamente fuera del espacio de búsqueda del
diccionario, para demostrar de forma responsable que la longitud/aleatoriedad
real sigue siendo la mejor defensa frente a un ataque de diccionario.

## 5. Mapeo de requisitos funcionales

| Requisito | Dónde se implementa |
|-----------|----------------------|
| RF-01 Carga de hashes objetivo (CSV o TXT) | `dataset_generator.cargar_objetivos` |
| RF-02 Generador de escenarios sintéticos | `dataset_generator.generar_dataset` |
| RF-03 Diccionario + motor de mutaciones | `dictionary.py` |
| RF-04 Modo secuencial (baseline) | `sequential_auditor.py` / `AuditorSecuencial` |
| RF-05 Modo concurrente escalable (1/2/4/8) | `threaded_auditor.py` + `parallel_auditor.py` |
| RF-06 Partición del espacio de búsqueda | `dictionary.generar_lotes_palabras` + cola compartida |
| RF-07 Multi-algoritmo + autodetección | `hash_engine.py` (`detectar_algoritmo_por_longitud`) |
| RF-08 Comunicación entre procesos/hilos (Queue) | `task_queue`, `result_queue` |
| RF-09 Exclusión mutua (Lock) | `bitacora_lock`, `contador_lock` |
| RF-10 Parada temprana (Event) | `stop_event` (ver `tests/test_motores.py::TestParadaTemprana`) |
| RF-11 Medición de tiempos de alta precisión | `time.perf_counter()` / `time.time()` |
| RF-12 Métricas (Speedup/Eficiencia/Throughput) | `metrics.py` |
| RF-13 Reporte de vulnerabilidades | `report_generator.py` |
| RNF-01 Solo bibliotecas estándar | todo el proyecto (incl. `charts.py`: SVG a mano) |
| RNF-02 Integridad de datos concurrente | `construir_mapa_objetivos` + dedup en colectores (ver tests) |
| RNF-05 Diseño orientado a objetos | `auditors.py`: `BaseAuditor` (ABC) + 3 subclases |
