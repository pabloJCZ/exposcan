# ExpoScan

Escáner de artefactos y configuraciones sensibles expuestas en aplicaciones web,
con una capa de análisis basada en IA (triage de hallazgos, expansión adaptativa
del diccionario y redacción de recomendaciones).

Proyecto de la asignatura **Proyectos de Ciberseguridad** — Pablo José Cano Zanatti (4º D).

> ⚠️ **Aviso legal.** Esta herramienta está pensada para auditorías de seguridad
> **autorizadas**. Úsala solo contra sistemas de tu propiedad o para los que
> tengas autorización expresa por escrito. El escaneo de sistemas ajenos sin
> permiso puede constituir un delito.

## Qué hace

- **Detección de archivos expuestos**: prueba un diccionario de rutas sensibles
  (`.env`, backups, `.git/`, paneles, logs…) y confirma los hallazgos.
- **Validación anti-falso-positivo**: compara cada respuesta con una línea base
  (ruta inexistente) para descartar *soft-404*, y confirma por firma de contenido.
- **Reconstrucción de repositorios `.git`**: si el directorio `.git/` está
  expuesto, descarga y reconstruye los archivos a partir de los objetos sueltos.
- **Cabeceras HTTP + TLS**: audita HSTS, CSP, cookies y la versión de TLS.
- **Capa de IA**:
  - *Triage*: clasifica cada hallazgo, detecta secretos y asigna severidad.
  - *Expansión adaptativa*: según la tecnología detectada, propone rutas nuevas
    y relanza el escaneo (bucle acotado).
  - *Recomendaciones*: redacta la remediación para el informe.
- **Informes** en JSON, CSV y HTML.

## Instalación

Requiere Python 3.9+.

```bash
git clone <url-del-repo>
cd exposcan
python -m venv .venv
source .venv/bin/activate        # en Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Uso

```bash
# Escaneo básico (motor de IA automático; cae a offline si no hay modelo/clave)
python -m exposcan.main -u http://objetivo.local:8000

# Forzar motor de IA y directorio de salida
python -m exposcan.main -u http://objetivo.local:8000 --ai offline -o resultado/

# Opciones útiles
python -m exposcan.main -u https://host --insecure --threads 30 --no-git
```

Opciones principales:

| Opción | Descripción |
|--------|-------------|
| `-u, --url` | URL objetivo (obligatoria) |
| `-w, --wordlist` | Diccionario de rutas (por defecto el incluido) |
| `-o, --output` | Carpeta de salida de los informes |
| `-t, --threads` | Hilos concurrentes (20 por defecto) |
| `--ai` | `auto` / `offline` / `ollama` / `api` |
| `--insecure` | No verificar certificado TLS |
| `--no-git`, `--no-headers`, `--no-expand` | Desactivar módulos |

## Configuración de la IA

El motor **offline** (por reglas) funciona sin configuración y no envía datos a
ningún sitio. Para usar un modelo real:

- **Local (Ollama)**: instala [Ollama](https://ollama.com), descarga un modelo
  (`ollama pull llama3.1`) y ejecuta con `--ai ollama`.
- **API externa**: copia `.env.example` a `.env`, pon tu clave en
  `EXPOSCAN_AI_KEY` y ejecuta con `--ai api`. La clave se lee del entorno y
  **nunca** se almacena en el repositorio.

## Laboratorio de pruebas

El repo incluye un laboratorio local con archivos trampa para probar la
herramienta de forma segura, sin tocar sistemas reales:

```bash
python lab/setup_lab.py          # crea los archivos trampa y lanza el servidor
# en otra terminal:
python -m exposcan.main -u http://127.0.0.1:8000 --ai offline -o resultado/
```

## Tests

```bash
pip install pytest
pytest -v
```

## Estructura

```
exposcan/
├── exposcan/
│   ├── main.py            # CLI y orquestación
│   ├── core/              # http, enumeración, validación, .git, cabeceras/TLS
│   ├── ai/                # proveedor, triage, expansión, recomendaciones
│   ├── report/            # informes JSON/CSV/HTML
│   └── wordlists/
├── lab/                   # laboratorio de pruebas local
├── tests/                 # tests unitarios (pytest)
├── requirements.txt
└── .env.example
```
