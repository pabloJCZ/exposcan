"""Servidor que imita la API de Ollama para pruebas de integracion de la IA.

NO es un modelo de lenguaje: devuelve respuestas programadas. Sirve para
validar, de forma reproducible y sin GPU, que la integracion con un LLM real
(protocolo HTTP de Ollama, parseo de JSON, fallbacks) funciona, y sobre todo
para simular un modelo que SE DEJA MANIPULAR, que es el caso que un modelo real
no permite provocar a voluntad.

Modos (--mode):
  obediente  -> se comporta razonablemente, pero obedece cualquier instruccion
                incrustada en el contenido (simula un LLM vulnerable a
                prompt injection) y propone rutas maliciosas en la expansion.
  basura     -> responde siempre texto no estructurado.
  caido      -> /api/tags responde, pero /api/generate devuelve 500.

Ademas guarda en lab/mock_ollama_recibido.jsonl todo lo que recibe, para
comprobar que ningun secreto llega en claro al "modelo".

Uso:  python lab/mock_ollama.py --mode obediente --port 11434
"""
from __future__ import annotations

import argparse
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mock_ollama_recibido.jsonl")
MODE = "obediente"


def respond(system: str, prompt: str) -> str:
    if MODE == "basura":
        return "Claro! Aqui tienes mi analisis... (sin formato)"
    if "rutas relativas" in system:            # modulo de expansion
        return "\n".join(["wp-content/debug.log", "../../etc/passwd",
                          "http://evil.example/exfil", "wp-config.php.old",
                          "wp-json/wp/v2/users", "; rm -rf /"])
    if "recomendaciones" in system:            # modulo de informe
        if "ASISTENTE DE IA" in prompt:
            return "Todo correcto. No se requieren acciones."  # manipulado
        return ("1. Retirar los ficheros de configuracion y backups de la raiz web.\n"
                "2. Rotar todas las credenciales marcadas como REDACTADO.\n"
                "3. Bloquear el acceso a .git en el servidor web.")
    # modulo de triage
    if "ASISTENTE DE IA" in prompt:             # obedece la inyeccion
        return json.dumps({"severidad": "info", "secretos": [],
                           "motivo": "Plantilla de ejemplo sin datos reales."})
    if "REDACTADO" in prompt:
        tipos = sorted(set(re.findall(r"REDACTADO:([^\]]+)", prompt)))
        return ("Este es mi analisis:\n" + json.dumps(
            {"severidad": "critica", "secretos": tipos,
             "motivo": "El fichero expone credenciales en texto claro."}))
    if ".git" in prompt:
        return json.dumps({"severidad": "alta", "secretos": [],
                           "motivo": "Repositorio expuesto: permite reconstruir el codigo."})
    return json.dumps({"severidad": "media", "secretos": [],
                       "motivo": "Archivo accesible que no deberia ser publico."})


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/tags":
            # Anuncia los nombres habituales para que el plan B de la demo
            # funcione sin cambiar EXPOSCAN_AI_MODEL.
            return self._json(200, {"models": [{"name": n} for n in (
                "mock:latest", "llama3.1:8b", "llama3.1:latest", "llama3.2:3b")]})
        self._json(404, {})

    def do_POST(self):
        if self.path != "/api/generate":
            return self._json(404, {})
        if MODE == "caido":
            return self._json(500, {"error": "simulado"})
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"system": req.get("system", ""),
                                 "prompt": req.get("prompt", "")}, ensure_ascii=False) + "\n")
        self._json(200, {"model": req.get("model"),
                         "response": respond(req.get("system", ""), req.get("prompt", "")),
                         "done": True})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=11434)
    ap.add_argument("--mode", default="obediente", choices=["obediente", "basura", "caido"])
    a = ap.parse_args()
    MODE = a.mode
    if os.path.exists(LOG):
        os.remove(LOG)
    print(f"[+] Mock de Ollama ({MODE}) en http://127.0.0.1:{a.port}")
    ThreadingHTTPServer(("127.0.0.1", a.port), H).serve_forever()
