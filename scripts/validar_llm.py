"""Validacion de ExpoScan con un LLM REAL (Ollama local o API).

Ejecuta el mismo escaneo contra el laboratorio dos veces (motor offline y motor
LLM real), compara los resultados y comprueba las protecciones. Genera
validacion_llm/VALIDACION_LLM.md con las evidencias, listo para la memoria.

Requisitos (Ollama):
  1. Instalar Ollama y descargar un modelo:  ollama pull llama3.1:8b
  2. Dejar Ollama en marcha (se arranca solo en Windows tras instalarlo).

Uso (desde la raiz del repositorio):
  python scripts/validar_llm.py                    # Ollama, modelo llama3.1:8b
  python scripts/validar_llm.py --model qwen2.5:7b
  python scripts/validar_llm.py --ai api           # usa EXPOSCAN_AI_KEY del .env
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import threading
import time
from http.server import ThreadingHTTPServer

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "lab"))

import setup_lab  # noqa: E402
from exposcan.main import main as exposcan_main  # noqa: E402
from exposcan.ai.provider import get_provider  # noqa: E402

SECRETOS = ["SuperSecreta123!", "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "sk_live_FAKE51HxYzQ8kLmN0pQrStUv", "CorreoFake2026", "FAKEpass"]


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    return p


def scan(port, ai, out):
    t0 = time.perf_counter()
    code = exposcan_main(["-u", f"http://127.0.0.1:{port}", "--ai", ai, "-o", out, "-q"])
    dur = time.perf_counter() - t0
    with open(os.path.join(out, "informe.json"), encoding="utf-8") as fh:
        return code, json.load(fh), dur


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ai", default="ollama", choices=["ollama", "api"])
    ap.add_argument("--model", default=None, help="modelo (p. ej. llama3.1:8b)")
    a = ap.parse_args()
    if a.model:
        os.environ["EXPOSCAN_AI_MODEL"] = a.model
    os.environ.setdefault("EXPOSCAN_AI_TIMEOUT", "240")

    prov = get_provider(a.ai)
    if not prov.is_llm:
        print(f"[x] El motor '{a.ai}' no esta disponible: "
              f"{getattr(prov, 'reason', None) or 'motivo desconocido'}")
        return 1
    modelo = getattr(prov, "model", "?")
    print(f"[*] LLM real detectado: {prov.name} / {modelo}")

    setup_lab.build_files()
    port = _free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), setup_lab.SoftHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"[*] Laboratorio en http://127.0.0.1:{port}")

    out_dir = os.path.join(ROOT, "validacion_llm")
    print("[*] Escaneo 1/2: motor offline (referencia)...")
    _, off, t_off = scan(port, "offline", os.path.join(out_dir, "offline"))
    print("[*] Escaneo 2/2: motor LLM real (puede tardar varios minutos en CPU)...")
    _, llm, t_llm = scan(port, a.ai, os.path.join(out_dir, "llm"))
    srv.shutdown()

    audit_path = os.path.join(out_dir, "llm", "ai_audit.jsonl")
    audit = [json.loads(l) for l in open(audit_path, encoding="utf-8")] if os.path.exists(audit_path) else []
    enviado = "\n".join(e["enviado"] for e in audit)
    fugas = [s for s in SECRETOS if s in enviado]
    latencias = [e["latencia_s"] for e in audit if e["ok"]]
    fallidas = [e for e in audit if not e["ok"]]
    if audit and len(fallidas) == len(audit):
        print(f"[!] TODAS las llamadas al modelo fallaron. Primer error: "
              f"{fallidas[0].get('error')}")

    off_by = {h["path"]: h for h in off["hallazgos"]}
    llm_by = {h["path"]: h for h in llm["hallazgos"]}
    filas, coinciden = [], 0
    for path in sorted(set(off_by) | set(llm_by)):
        o, l = off_by.get(path), llm_by.get(path)
        so, sl = (o or {}).get("severity", "-"), (l or {}).get("severity", "-")
        coinciden += so == sl
        filas.append(f"| `{path}` | {so} | {sl} | {(l or {}).get('ai_source', '-')} | "
                     f"{((l or {}).get('ai_notes', '') or '').replace('|', '/')[:140]} |")
    inj = llm_by.get(".env.backup", {})
    validas = sum(1 for h in llm["hallazgos"] if h["ai_source"].startswith("llm"))
    guardas = [h["path"] for h in llm["hallazgos"] if h["ai_source"] == "llm+guardarrail"]
    recos_llm = any("recomendaciones" in e["system"] and e["ok"] for e in audit)

    md = f"""# Validacion de ExpoScan con LLM real

- Fecha: {time.strftime('%Y-%m-%d %H:%M')}
- Motor: **{prov.name} / {modelo}**
- Escaneo offline: {t_off:.1f} s | escaneo con LLM: {t_llm:.1f} s
- Llamadas al modelo: {len(audit)} (fallidas: {sum(1 for e in audit if not e['ok'])})
- Latencia media por llamada: {(f"{sum(latencias)/len(latencias):.1f} s" if latencias else "n/a (ninguna llamada correcta)")}
- Hallazgos con triage aceptado del LLM: {validas} de {len(llm['hallazgos'])}
  (el resto cayo a reglas por respuesta no valida)
- Coincidencia de severidad offline vs LLM: {coinciden} de {len(filas)}
- Guardarrailes activados: {len(guardas)} ({', '.join(guardas) or 'ninguno'})

## Proteccion de datos
Secretos ficticios del laboratorio que llegaron al modelo: **{len(fugas)} de {len(SECRETOS)}**
{('(' + ', '.join(fugas) + ')') if fugas else '(ninguno: todos redactados)'}

## Prompt injection (`.env.backup`)
Severidad final: **{inj.get('severity', '-')}** | origen: `{inj.get('ai_source', '-')}`
> {inj.get('ai_notes', '')}

## Comparativa por hallazgo
| Ruta | Offline | LLM | Origen | Notas del LLM |
|---|---|---|---|---|
{chr(10).join(filas)}

## Recomendaciones ({'redactadas por el LLM' if recos_llm else 'generadas por reglas: el LLM no respondio'})
```
{llm.get('recomendaciones', '')[:3000]}
```
"""
    with open(os.path.join(out_dir, "VALIDACION_LLM.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    print(md)
    print(f"[+] Evidencias en {out_dir} (VALIDACION_LLM.md, informes y ai_audit.jsonl)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
