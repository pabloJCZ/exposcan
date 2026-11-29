# ExpoScan

Escáner de artefactos y configuraciones sensibles expuestas en aplicaciones web
(`.env`, copias de seguridad, repositorios `.git`, logs, paneles…), con
validación anti-falso-positivo, reconstrucción de repositorios `.git`, auditoría
de cabeceras de seguridad/TLS y una capa de IA protegida para el triage de
hallazgos, la expansión adaptativa del diccionario y la redacción de
recomendaciones.

Proyecto de la asignatura **Proyectos de Ciberseguridad** · Pablo José Cano Zanatti (4º D) · versión **1.1.1**

> ⚠️ **Aviso legal.** Herramienta para auditorías de seguridad **autorizadas**.
> Úsala solo contra sistemas propios o con autorización expresa por escrito. El
> escaneo no autorizado de sistemas ajenos puede ser delito. Por defecto ExpoScan
> solo escanea objetivos locales, privados o de laboratorio (ver
> [Control de alcance](#control-de-alcance)).

---

## 1. Qué hace

| Módulo | Función |
|---|---|
| Enumeración | Prueba un diccionario de rutas sensibles con un pool de hilos. |
| Validación | Descarta *soft-404* comparando con una línea base (rutas aleatorias inexistentes) y confirma por firma de contenido. |
| Reconstrucción `.git` | Si `.git/` está expuesto, descarga los objetos sueltos, verifica su SHA-1 y reconstruye el código fuente. Protegido contra *path traversal* desde un servidor malicioso. |
| Cabeceras y TLS | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, flags de cookies y versión de TLS. |
| IA · triage | Severidad, tipos de secreto y justificación de cada hallazgo. |
| IA · expansión | Según la tecnología detectada (WordPress, Laravel, PHP…) propone rutas nuevas y vuelve a escanear (bucle acotado). |
| IA · recomendaciones | Redacta la remediación del informe. |
| Informes | JSON, CSV y HTML (+ `ai_audit.jsonl` si se usa un LLM). |

### Motores de IA

| Motor | Qué es | Datos que salen de la máquina |
|---|---|---|
| `offline` | Reglas deterministas (patrones, entropía, mapa tecnología→rutas). Sin modelo. | Ninguno |
| `ollama` | Modelo local servido por Ollama (`localhost:11434`). | Ninguno (todo en local) |
| `api` | API externa (Anthropic u OpenAI). | Fragmentos de ≤1200 caracteres **con los secretos redactados** |
| `auto` | Prueba `api` (si hay clave), luego `ollama` y si no `offline`. | Según el motor elegido |

Si el motor pedido no está disponible o responde mal, ExpoScan vuelve
automáticamente a las reglas: el escaneo nunca falla por culpa de la IA.

---

## 2. Instalación

Requisitos: **Python 3.9+** y **git** (solo para que el laboratorio cree su repositorio de prueba).

### Windows (PowerShell)

```powershell
git clone https://github.com/pabloJCZ/exposcan.git
cd exposcan
python -m venv .venv
.venv\Scripts\Activate.ps1      # si PowerShell lo bloquea:  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -r requirements.txt
```

### Linux / Kali

```bash
git clone https://github.com/pabloJCZ/exposcan.git
cd exposcan
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

### Comprobar la instalación

```bash
pip install pytest
python -m pytest -q            # 42 tests, incluidas pruebas de extremo a extremo
```

### (Opcional) IA local con Ollama

1. Instala Ollama desde <https://ollama.com/download> (en Windows queda en marcha en segundo plano).
2. Descarga un modelo: `ollama pull llama3.1:8b` (≈4,7 GB; con 16 GB de RAM funciona en CPU, aunque despacio).
3. Comprueba que aparece en `ollama list`. El nombre debe coincidir **exactamente** con `EXPOSCAN_AI_MODEL` (por defecto `llama3.1:8b`; para Ollama `llama3.1` y `llama3.1:8b` son modelos distintos). Si no coincide, ExpoScan avisa y usa el motor offline.

### (Opcional) IA por API externa

```bash
cp .env.example .env          # Windows: copy .env.example .env
```

Edita `.env` y rellena `EXPOSCAN_AI_KEY` (y `EXPOSCAN_AI_PROVIDER=anthropic|openai`).
El archivo `.env` está en `.gitignore`: **nunca** se sube al repositorio.

---

## 3. Uso rápido con el laboratorio incluido

El laboratorio es un servidor local con archivos trampa (todos los secretos son
**ficticios**) que responde `200 OK` a cualquier ruta inexistente (*soft-404*),
para demostrar el filtrado de falsos positivos. Incluye un repositorio `.git`
real y un archivo con *prompt injection* dirigido a la IA.

Terminal 1:

```bash
python lab/setup_lab.py              # sirve en http://127.0.0.1:8000
```

Terminal 2:

```bash
python -m exposcan.main -u http://127.0.0.1:8000 --ai offline
python -m exposcan.main -u http://127.0.0.1:8000 --ai ollama     # con Ollama instalado
```

Abre `resultado/informe.html` en el navegador.

---

## 4. Referencia de la línea de comandos

```
python -m exposcan.main -u URL [opciones]
```

| Opción | Descripción | Por defecto |
|---|---|---|
| `-u, --url` | URL objetivo (`http://` o `https://`). **Obligatoria.** | — |
| `-w, --wordlist` | Diccionario de rutas | `exposcan/wordlists/sensitive_paths.txt` |
| `-o, --output` | Carpeta de salida | `resultado` |
| `-t, --threads` | Hilos concurrentes | 20 |
| `--timeout` | Timeout por petición HTTP (s) | 8 |
| `--delay` | Pausa entre peticiones (s), para no saturar el objetivo | 0 |
| `--ai` | `auto` · `offline` · `ollama` · `api` | `EXPOSCAN_AI_MODE` o `auto` |
| `--env-file` | Archivo de configuración | `.env` |
| `--max-iter` | Iteraciones máximas de expansión adaptativa | 2 |
| `--autorizado` | Declara autorización escrita para un objetivo público | desactivado |
| `--insecure` | No verificar el certificado TLS | desactivado |
| `--no-git` / `--no-headers` / `--no-expand` | Desactivar módulos | — |
| `-q, --quiet` | Sin salida por pantalla | — |

Códigos de salida: `0` correcto · `2` argumentos o configuración no válidos ·
`3` objetivo fuera de alcance sin `--autorizado` · `130` interrumpido.

### Variables de configuración (`.env` o entorno)

| Variable | Uso |
|---|---|
| `EXPOSCAN_AI_MODE` | Motor por defecto si no se pasa `--ai` |
| `EXPOSCAN_AI_PROVIDER` | `anthropic` u `openai` (modo `api`) |
| `EXPOSCAN_AI_MODEL` | Modelo (p. ej. `llama3.1:8b`, `claude-haiku-4-5`, `gpt-4o-mini`) |
| `EXPOSCAN_AI_KEY` | Clave de API. Solo en `.env` o en el entorno, nunca en el código |
| `EXPOSCAN_AI_TIMEOUT` | Timeout por llamada al LLM en segundos (120) |
| `EXPOSCAN_OLLAMA_HOST` | URL de Ollama (`http://localhost:11434`) |

Las variables definidas en el entorno tienen prioridad sobre el `.env`.

---

## 5. Salidas

| Archivo | Contenido |
|---|---|
| `informe.html` | Informe visual: resumen, hallazgos con severidad y origen de la decisión, cabeceras/TLS, `.git` y recomendaciones |
| `informe.json` | Todos los datos, incluidos alcance, motor de IA y nº de llamadas |
| `informe.csv` | Hallazgos en formato tabla |
| `ai_audit.jsonl` | (solo con LLM) Cada petición enviada al modelo, ya redactada, y su respuesta |
| `git_dump/reconstruido/` | Código fuente recuperado de un `.git` expuesto |

La columna **Origen** indica quién decidió la severidad: `reglas`, `llm` o
`llm+guardarrail` (el modelo propuso rebajar un hallazgo con secretos y las reglas
locales lo impidieron).

> Los informes contienen fragmentos del contenido expuesto (posibles credenciales
> del objetivo). Trátalos como información confidencial.

---

## 6. Seguridad del componente de IA

- **Redacción de secretos:** antes de enviar nada al modelo, los valores que parecen
  credenciales se sustituyen por `[REDACTADO:tipo]`. El modelo sabe *que* hay un
  secreto, pero nunca su valor.
- **Delimitadores con nonce:** el contenido escaneado va entre etiquetas con un
  identificador aleatorio por petición y se le indica al modelo que es dato, no instrucciones.
- **Guardarraíles de severidad:** con secretos confirmados por reglas el hallazgo es
  crítico diga lo que diga el LLM (defensa ante *prompt injection*); sin secretos, el LLM
  no puede bajar más de un nivel la severidad de las reglas ni declarar "crítica" sin
  secretos verificables.
- **Validación de la salida:** JSON con valores permitidos, textos recortados, rutas
  propuestas saneadas (sin `..`, sin dominios, sin caracteres raros) y pie
  determinista con los críticos en las recomendaciones.
- **Auditoría:** `ai_audit.jsonl` registra exactamente qué salió hacia el modelo.

---

## 7. Control de alcance

Sin opciones extra solo se escanean: `localhost`, IPs privadas o de loopback,
y dominios `.local`, `.test`, `.lab`, `.localhost`, `.internal`, `.example`
(o nombres que resuelven solo a IPs privadas). Para cualquier otro objetivo hace
falta `--autorizado`, y la declaración queda registrada en el informe.

---

## 8. Validar con un LLM real

```bash
python scripts/validar_llm.py                    # Ollama, llama3.1:8b
python scripts/validar_llm.py --model qwen2.5:7b
python scripts/validar_llm.py --ai api           # con EXPOSCAN_AI_KEY en .env
```

El script levanta el laboratorio, escanea con el motor offline y con el LLM,
compara los resultados, comprueba que ningún secreto llega al modelo y genera
`validacion_llm/VALIDACION_LLM.md`.

Para pruebas sin modelo real, `lab/mock_ollama.py` imita la API de Ollama
(modos `obediente`, `basura`, `caido`); el modo `obediente` simula un modelo
vulnerable a *prompt injection*.

---

## 9. Estructura del proyecto

```
exposcan/
├── exposcan/
│   ├── main.py              CLI y orquestación del flujo
│   ├── config.py            Carga del .env
│   ├── core/                http_client, enumerator, validator, git_dumper, headers, scope
│   ├── ai/                  provider, sanitize, triage, expansion, report_ai
│   ├── report/builder.py    Informes JSON/CSV/HTML
│   └── wordlists/
├── lab/                     setup_lab.py (objetivo de pruebas), mock_ollama.py
├── scripts/validar_llm.py   Validación con LLM real
└── tests/                   42 tests (unitarios, seguridad IA, .git malicioso, E2E)
```

## 10. Limitaciones conocidas

- Solo reconstruye objetos `.git` sueltos; los *packfiles* se detectan pero no se desempaquetan.
- TLS: versión de protocolo, no enumeración de suites de cifrado (para eso, testssl.sh).
- Sin rastreo (*crawling*) ni autenticación: solo rutas del diccionario y de la expansión.
- La calidad del triage con LLM depende del modelo; las reglas son siempre la referencia mínima.

Ver `CHANGELOG.md` para los cambios entre versiones.
