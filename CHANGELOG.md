# Changelog

## 1.1.1 — tras la validación con un LLM real (2026-11-29)

Validación con Ollama + Llama 3.1 8B en el equipo del alumno (CPU, 12 llamadas, 11,8 s de media).
El modelo cayó en la *prompt injection* del laboratorio (propuso `info` para `.env.backup`) y el
guardarraíl lo mantuvo en `critica`; 0 de 6 secretos llegaron al modelo. La prueba destapó:

### Corregido
- El modelo por defecto era `llama3.1` y la documentación pedía descargar `llama3.1:8b`: para Ollama
  son modelos distintos y las 14 llamadas fallaban. Ahora el defecto es `llama3.1:8b`.
- `--ai ollama` se daba por disponible con solo responder Ollama; ahora se comprueba que el modelo
  está instalado y, si no, se explica el motivo y el comando `ollama pull`.
- La expansión del LLM sustituía al mapa de reglas y se perdió `wp-content/debug.log`: ahora se suman.
- Las reglas del triage no contaban como secreto lo que la redacción sí detectaba (`backup.zip`).
- `validar_llm.py` etiquetaba como "del LLM" recomendaciones que eran de reglas.

### Añadido
- Guardarraíles sin secretos: el LLM no puede bajar más de un nivel la severidad de las reglas
  (observado: `.git/config` de alta a baja) ni declarar `critica` sin secretos verificables
  (observado: "credenciales" inventadas en `.git/HEAD`).
- El error de cada llamada fallida queda en `ai_audit.jsonl`.
- Tests: 36 → 42.

## 1.1.0 — entrega final (2026-11)

Cambios tras revisar el código generado por IA en la v1.0 y endurecer el componente de IA.

### Corregido
- **`.env` no se cargaba:** el README pedía copiarlo, pero el código solo leía variables del sistema. Nuevo `config.py`.
- **Path traversal en la reconstrucción `.git`:** un servidor malicioso podía escribir fuera de la carpeta de salida con nombres `../` o rutas absolutas en el árbol git.
- **`RecursionError`** en historiales `.git` largos (recorrido recursivo → iterativo con límite de objetos).
- Objetos `.git` sin verificar: ahora se comprueba su SHA-1.
- Modo `auto` ignoraba `EXPOSCAN_AI_MODEL`/`PROVIDER`; timeout fijo de 60 s insuficiente en CPU.
- `.htpasswd` no se marcaba como crítico (faltaba el patrón de hash de contraseña).

### Añadido
- Redacción de secretos antes de enviar datos al LLM (`ai/sanitize.py`).
- Delimitadores con nonce aleatorio (sustituyen al `<<< >>>` fijo).
- Guardarraíl: el LLM no puede rebajar la severidad de un hallazgo con secretos confirmados.
- Pie determinista con los críticos en las recomendaciones redactadas por el LLM.
- Auditoría de prompts (`ai_audit.jsonl`) y columna "origen" en los informes.
- Control de alcance (`--autorizado` para objetivos públicos).
- Laboratorio con *prompt injection*, `lab/mock_ollama.py`, `scripts/validar_llm.py`.
- Tests: 17 → 36 (seguridad de IA, `.git` malicioso, alcance, configuración, E2E).

## 1.0.0 — entrega intermedia (2026-10-24)
Núcleo funcional: enumeración, validación anti-soft-404, reconstrucción `.git`, cabeceras/TLS, capa de IA (offline/Ollama/API), informes y laboratorio.
