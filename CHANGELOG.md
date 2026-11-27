# Changelog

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
