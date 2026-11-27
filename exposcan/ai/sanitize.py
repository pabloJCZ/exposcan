"""Proteccion de los datos que se envian al modelo de IA.

Tres medidas, aplicadas ANTES de que cualquier contenido del objetivo llegue a
un LLM (local u externo):

1. Redaccion de secretos (minimizacion de datos): los valores que parecen
   credenciales se sustituyen por marcadores del tipo [REDACTADO:clave AWS].
   El modelo sigue viendo QUE hay un secreto y de que tipo (lo necesario para
   clasificar), pero nunca su valor. Asi, en modo API, un tercero no recibe las
   credenciales del sistema auditado.

2. Delimitadores con nonce: el contenido no confiable se encapsula entre
   etiquetas con un identificador aleatorio por peticion. En la v1.0 el
   delimitador era fijo (<<< >>>) y un archivo malicioso podia "cerrarlo" y
   colar instrucciones fuera del bloque de datos.

3. Limpieza de caracteres de control y recorte de longitud.

La deteccion de secretos se hace SIEMPRE en local con reglas; el LLM solo
complementa. Ver triage.py para el guardarrail de severidad.
"""
from __future__ import annotations

import math
import re
import secrets as _secrets
from typing import List, Tuple

MAX_CHARS = 1200

# (nombre, patron, grupo_a_redactar). grupo 0 = toda la coincidencia.
REDACTION_RULES: List[Tuple[str, re.Pattern, int]] = [
    ("clave privada", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----.*?"
        r"(?:-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|$)", re.S), 0),
    ("clave AWS", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0),
    ("token JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+)?"), 0),
    ("credencial en URL", re.compile(r"(?<=://)[^/\s:@]+:[^/\s:@]+(?=@)"), 0),
    ("hash de contrasena", re.compile(r"\$(?:apr1|2[aby]|1|5|6)\$[^\s:]+"), 0),
    ("valor sensible", re.compile(
        r"(?i)\b[\w.-]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|"
        r"access[_-]?key|private[_-]?key|app[_-]?key|auth|credential)[\w.-]*"
        r"\s*[=:]\s*['\"]?([^'\"\s,;]{3,})"), 1),
]

HIGH_ENTROPY = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def redact(text: str) -> Tuple[str, List[str]]:
    """Devuelve (texto_redactado, tipos_de_secreto_redactados)."""
    kinds: List[str] = []
    out = text
    for name, pat, group in REDACTION_RULES:
        def _sub(m, name=name, group=group):
            kinds.append(name)
            if group == 0:
                return f"[REDACTADO:{name}]"
            whole, val = m.group(0), m.group(group)
            return whole.replace(val, f"[REDACTADO:{name}]")
        out = pat.sub(_sub, out)

    def _ent(m):
        tok = m.group(0)
        if "REDACTADO" in tok or entropy(tok) <= 4.0:
            return tok
        kinds.append("cadena de alta entropia")
        return "[REDACTADO:cadena de alta entropia]"
    out = HIGH_ENTROPY.sub(_ent, out)
    return out, sorted(set(kinds))


def clean(text: str, max_chars: int = MAX_CHARS) -> str:
    return CONTROL.sub("", text)[:max_chars]


def wrap_untrusted(text: str) -> Tuple[str, str]:
    """Encapsula contenido no confiable con un nonce aleatorio.

    Devuelve (bloque, etiqueta). Cualquier intento del contenido de imitar la
    etiqueta se neutraliza; como el nonce es aleatorio, el atacante no puede
    conocer de antemano la etiqueta de cierre correcta.
    """
    tag = "dato-" + _secrets.token_hex(6)
    safe = re.sub(r"</?\s*dato-[0-9a-f]*", "[etiqueta-eliminada]", text, flags=re.I)
    return f"<{tag}>\n{safe}\n</{tag}>", tag


def prepare_for_llm(text: str) -> Tuple[str, str, List[str]]:
    """Pipeline completo: limpiar -> redactar -> encapsular."""
    redacted, kinds = redact(clean(text))
    block, tag = wrap_untrusted(redacted)
    return block, tag, kinds
