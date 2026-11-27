"""Abstraccion de proveedor de IA.

El resto de modulos de IA (triage, expansion, informe) no conocen el proveedor
concreto: piden una compleción de texto a traves de esta interfaz. Hay tres
implementaciones:

- OfflineProvider: no usa ningun modelo. Devuelve None, lo que hace que cada
  modulo caiga en su logica determinista por reglas. Permite ejecutar la
  herramienta y generar evidencias sin clave de API ni modelo local.
- OllamaProvider: llama a un modelo local servido por Ollama en localhost.
- ApiProvider: llama a una API externa (Anthropic u OpenAI). Requiere que la
  clave este en una variable de entorno; NUNCA se guarda en el repositorio.

La seleccion se hace por configuracion/variables de entorno en get_provider().

NOTA DE SEGURIDAD: el contenido de los archivos hallados es entrada NO confiable
y puede contener instrucciones dirigidas al modelo (prompt injection). Los
modulos que construyen prompts encapsulan ese contenido como dato y nunca lo
tratan como instrucciones; ademas se envia solo un fragmento acotado.
"""
from __future__ import annotations

import json
import os
import urllib.request
from typing import Optional

from ..config import ai_timeout


class AIProvider:
    name = "base"
    is_llm = False

    def complete(self, system: str, user: str) -> Optional[str]:
        raise NotImplementedError

    def available(self) -> bool:
        return True


class OfflineProvider(AIProvider):
    """Sin modelo: fuerza el uso de la logica determinista de cada modulo."""
    name = "offline"
    is_llm = False

    def complete(self, system: str, user: str) -> Optional[str]:
        return None


class OllamaProvider(AIProvider):
    name = "ollama"
    is_llm = True

    def __init__(self, model: str = "llama3.1", host: str = "http://localhost:11434"):
        self.model = model
        self.host = host.rstrip("/")

    def available(self) -> bool:
        try:
            with urllib.request.urlopen(f"{self.host}/api/tags", timeout=3):
                return True
        except Exception:
            return False

    def complete(self, system: str, user: str) -> Optional[str]:
        payload = json.dumps({
            "model": self.model,
            "system": system,
            "prompt": user,
            "stream": False,
        }).encode()
        req = urllib.request.Request(f"{self.host}/api/generate",
                                     data=payload,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=ai_timeout()) as resp:
                data = json.loads(resp.read())
                return data.get("response")
        except Exception:
            return None


class ApiProvider(AIProvider):
    name = "api"
    is_llm = True

    def __init__(self, provider: str = "anthropic", model: Optional[str] = None):
        self.provider = provider
        self.model = model
        # La clave se lee del entorno; no se persiste.
        self.api_key = os.environ.get("EXPOSCAN_AI_KEY") or ""

    def available(self) -> bool:
        return bool(self.api_key)

    def complete(self, system: str, user: str) -> Optional[str]:
        if not self.api_key:
            return None
        try:
            if self.provider == "anthropic":
                return self._anthropic(system, user)
            return self._openai(system, user)
        except Exception:
            return None

    def _anthropic(self, system: str, user: str) -> Optional[str]:
        body = json.dumps({
            "model": self.model or "claude-haiku-4-5",
            "max_tokens": 1024,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }).encode()
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages", data=body,
            headers={"content-type": "application/json",
                     "x-api-key": self.api_key,
                     "anthropic-version": "2023-06-01"})
        with urllib.request.urlopen(req, timeout=ai_timeout()) as resp:
            data = json.loads(resp.read())
            return "".join(b.get("text", "") for b in data.get("content", []))

    def _openai(self, system: str, user: str) -> Optional[str]:
        body = json.dumps({
            "model": self.model or "gpt-4o-mini",
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }).encode()
        req = urllib.request.Request(
            "https://api.openai.com/v1/chat/completions", data=body,
            headers={"content-type": "application/json",
                     "authorization": f"Bearer {self.api_key}"})
        with urllib.request.urlopen(req, timeout=ai_timeout()) as resp:
            data = json.loads(resp.read())
            return data["choices"][0]["message"]["content"]


def get_provider(mode: str = "auto") -> AIProvider:
    """Selecciona el proveedor segun el modo pedido o las variables de entorno.

    mode: 'offline' | 'ollama' | 'api' | 'auto'
    En 'auto' se intenta API (si hay clave), luego Ollama (si responde), y en
    ultimo termino offline.
    """
    mode = (mode or "auto").lower()
    if mode == "offline":
        return OfflineProvider()
    if mode == "ollama":
        p = OllamaProvider(model=os.environ.get("EXPOSCAN_AI_MODEL", "llama3.1"),
                           host=os.environ.get("EXPOSCAN_OLLAMA_HOST",
                                               "http://localhost:11434"))
        return p if p.available() else OfflineProvider()
    if mode == "api":
        p = ApiProvider(provider=os.environ.get("EXPOSCAN_AI_PROVIDER", "anthropic"),
                        model=os.environ.get("EXPOSCAN_AI_MODEL"))
        return p if p.available() else OfflineProvider()
    # auto: respeta EXPOSCAN_AI_PROVIDER / EXPOSCAN_AI_MODEL igual que los
    # modos explicitos (en la v1.0 'auto' los ignoraba).
    api = ApiProvider(provider=os.environ.get("EXPOSCAN_AI_PROVIDER", "anthropic"),
                      model=os.environ.get("EXPOSCAN_AI_MODEL"))
    if api.available():
        return api
    ollama = OllamaProvider(model=os.environ.get("EXPOSCAN_AI_MODEL", "llama3.1"),
                            host=os.environ.get("EXPOSCAN_OLLAMA_HOST",
                                                "http://localhost:11434"))
    if ollama.available():
        return ollama
    return OfflineProvider()


class AuditedProvider(AIProvider):
    """Envoltorio que registra cada llamada al LLM en un archivo JSONL.

    Permite comprobar a posteriori EXACTAMENTE que datos salieron de la maquina
    (ya redactados) y que devolvio el modelo. Es la evidencia de la minimizacion
    de datos y facilita detectar respuestas anomalas (p. ej. prompt injection).
    """

    def __init__(self, inner: AIProvider, log_path: str):
        self.inner = inner
        self.log_path = log_path
        self.name = inner.name
        self.is_llm = inner.is_llm
        self.calls = 0
        self.failures = 0

    def available(self) -> bool:
        return self.inner.available()

    def complete(self, system: str, user: str) -> Optional[str]:
        import time
        t0 = time.perf_counter()
        out = self.inner.complete(system, user)
        self.calls += 1
        if out is None:
            self.failures += 1
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "proveedor": self.inner.name,
            "modelo": getattr(self.inner, "model", None),
            "externo": isinstance(self.inner, ApiProvider),
            "latencia_s": round(time.perf_counter() - t0, 2),
            "system": system,
            "enviado": user,
            "respuesta": (out or "")[:2000],
            "ok": out is not None,
        }
        os.makedirs(os.path.dirname(self.log_path) or ".", exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return out
