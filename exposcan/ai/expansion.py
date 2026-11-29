"""Expansion adaptativa del diccionario.

A partir de las tecnologias detectadas en el objetivo (por cabeceras y por los
hallazgos), propone rutas adicionales especificas de esa tecnologia para
relanzar el escaneo. Es el comportamiento semi-agentico de la herramienta:
escanear -> aprender -> volver a escanear, con un limite de iteraciones.

Con LLM, se le pide que sugiera rutas. En modo offline se usa un mapa
tecnologia -> rutas. En ambos casos, las rutas propuestas se SANEAN antes de
usarse (sin esquemas, sin saltos de directorio, sin dominios externos): la
salida del modelo nunca se usa sin validar.
"""
from __future__ import annotations

import re
from typing import Dict, List

from .provider import AIProvider

# Mapa de firmas de tecnologia -> rutas tipicas a probar.
TECH_PATHS: Dict[str, List[str]] = {
    "wordpress": ["wp-config.php.bak", "wp-content/debug.log",
                  "wp-json/wp/v2/users", "wp-content/uploads/"],
    "laravel": [".env", "storage/logs/laravel.log", "telescope/requests",
                "vendor/composer/installed.json"],
    "django": ["settings.py.bak", "static/admin/", "__debug__/"],
    "php": ["phpinfo.php", "info.php", "config.php.bak"],
    "node": [".npmrc", "package.json", "npm-debug.log"],
    "apache": [".htaccess", ".htpasswd", "server-status"],
    "nginx": ["nginx.conf", ".well-known/"],
}

# Firmas para inferir tecnologia a partir de cabeceras/cuerpo.
TECH_SIGNATURES = {
    "wordpress": re.compile(r"wp-content|wp-includes|x-powered.*wordpress", re.I),
    "laravel": re.compile(r"laravel_session|XSRF-TOKEN", re.I),
    "django": re.compile(r"csrftoken|django", re.I),
    "php": re.compile(r"PHPSESSID|x-powered-by:\s*php", re.I),
    "node": re.compile(r"express|x-powered-by:\s*express", re.I),
    "apache": re.compile(r"server:\s*apache", re.I),
    "nginx": re.compile(r"server:\s*nginx", re.I),
}

VALID_PATH = re.compile(r"^[A-Za-z0-9._/\-]{1,100}$")


def detect_tech(headers: dict, findings_preview: str) -> List[str]:
    blob = " ".join(f"{k}: {v}" for k, v in headers.items()) + " " + findings_preview
    return [tech for tech, sig in TECH_SIGNATURES.items() if sig.search(blob)]


def _sanitize(paths: List[str], already: set) -> List[str]:
    clean = []
    for p in paths:
        p = p.strip().lstrip("/")
        if not p or p in already:
            continue
        if ".." in p or "://" in p:       # evita saltos y dominios externos
            continue
        if not VALID_PATH.match(p):
            continue
        clean.append(p)
    return clean


def _llm_expand(techs: List[str], already: set, provider: AIProvider) -> List[str]:
    system = ("Eres un asistente de pentesting. Dada una lista de tecnologias, "
              "sugiere rutas relativas tipicas donde suelen quedar expuestos "
              "archivos sensibles. Responde SOLO con una ruta por linea, sin "
              "explicaciones, sin barra inicial, sin dominios.")
    user = "Tecnologias detectadas: " + ", ".join(techs)
    out = provider.complete(system, user)
    if not out:
        return []
    return _sanitize(out.splitlines(), already)


def expand(techs: List[str], already_scanned: set, provider: AIProvider,
           max_new: int = 40) -> List[str]:
    if not techs:
        return []
    # Las rutas del mapa de reglas van SIEMPRE; las del LLM se suman despues.
    # En la v1.1 el LLM sustituia al mapa, y en la validacion con Llama 3.1 8B
    # se perdio wp-content/debug.log, que el mapa si encontraba.
    candidate = []
    for t in techs:
        candidate.extend(TECH_PATHS.get(t, []))
    new_paths: List[str] = _sanitize(candidate, already_scanned)
    if provider.is_llm:
        new_paths += _llm_expand(techs, already_scanned | set(new_paths), provider)
    # Dedup preservando orden y limite
    seen = set()
    result = []
    for p in new_paths:
        if p not in seen:
            seen.add(p)
            result.append(p)
        if len(result) >= max_new:
            break
    return result
