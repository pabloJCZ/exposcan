"""Carga de configuracion desde un archivo .env (sin dependencias externas).

Hasta la version 1.0 el README indicaba "copia .env.example a .env", pero el
codigo solo leia variables de entorno del sistema: el .env nunca se cargaba.
Este modulo corrige esa discrepancia detectada al revisar el codigo generado.

Reglas:
- Formato CLAVE=valor, una por linea; se ignoran lineas vacias y comentarios (#).
- Se admiten valores entre comillas simples o dobles.
- Las variables YA definidas en el entorno tienen prioridad (no se pisan), para
  que un usuario pueda sobrescribir el .env desde la linea de comandos.
- Solo se cargan claves con prefijo EXPOSCAN_ (principio de minimo efecto:
  un .env ajeno no altera otras variables del proceso).
"""
from __future__ import annotations

import os
from typing import Dict

PREFIX = "EXPOSCAN_"


def parse_env(text: str) -> Dict[str, str]:
    data: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):]
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        elif " #" in value:                     # comentario al final de linea
            value = value.split(" #", 1)[0].rstrip()
        if key.startswith(PREFIX):
            data[key] = value
    return data


def load_dotenv(path: str = ".env") -> Dict[str, str]:
    """Carga el .env en os.environ sin sobrescribir lo ya definido.

    Devuelve las claves efectivamente cargadas (sin valores, por seguridad,
    quien llame no deberia imprimirlas).
    """
    if not os.path.isfile(path):
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        parsed = parse_env(fh.read())
    loaded = {}
    for k, v in parsed.items():
        if k not in os.environ and v != "":
            os.environ[k] = v
            loaded[k] = v
    return loaded


def ai_timeout(default: float = 120.0) -> float:
    """Timeout de las llamadas al LLM. En CPU sin GPU un modelo de 8B puede
    tardar mas de 60 s en responder, por eso el valor por defecto sube a 120."""
    try:
        return float(os.environ.get("EXPOSCAN_AI_TIMEOUT", default))
    except ValueError:
        return default
