"""Validacion de hallazgos: distingue exposiciones reales de falsos positivos.

El problema: muchos servidores responden 200 OK con una pagina generica ante
rutas inexistentes (patron 'soft-404'). Mirar solo el codigo de estado produce
ruido. Este modulo resuelve eso de dos formas complementarias:

1. Linea base (baseline diffing): antes de escanear se piden una o varias rutas
   aleatorias que seguro no existen. Cada hallazgo se compara con esa linea
   base; si se parece demasiado, se descarta como soft-404.

2. Firmas de contenido: para tipos de artefacto conocidos (.env, .git/config,
   volcados SQL...) se comprueba que el contenido encaje con el patron esperado,
   lo que eleva la confianza del hallazgo.
"""
from __future__ import annotations

import difflib
import random
import re
import string
from dataclasses import dataclass
from typing import Optional

from .http_client import HttpClient, HttpResponse


@dataclass
class Baseline:
    """Huella del comportamiento del servidor ante rutas inexistentes."""
    status: int
    length: int
    sample: str  # primeros KB del cuerpo, para comparar por similitud


# Firmas de contenido: regex que confirma que el cuerpo es lo que esperamos.
CONTENT_SIGNATURES = {
    ".env": re.compile(r"^[A-Z0-9_]+\s*=", re.MULTILINE),
    ".git/config": re.compile(r"\[core\]", re.IGNORECASE),
    ".git/HEAD": re.compile(r"^ref:\s+refs/", re.MULTILINE),
    "dump.sql": re.compile(r"(INSERT INTO|CREATE TABLE|DROP TABLE)", re.IGNORECASE),
    "db.sql": re.compile(r"(INSERT INTO|CREATE TABLE|DROP TABLE)", re.IGNORECASE),
    "backup.sql": re.compile(r"(INSERT INTO|CREATE TABLE)", re.IGNORECASE),
    "phpinfo.php": re.compile(r"phpinfo\(\)|PHP Version", re.IGNORECASE),
    ".htpasswd": re.compile(r"^[^:]+:\$?[\w./$]+", re.MULTILINE),
    "config.json": re.compile(r"[{]"),
}

# Umbral de similitud por encima del cual consideramos que un hallazgo es en
# realidad la misma pagina que la linea base (soft-404).
SIMILARITY_THRESHOLD = 0.90
SAMPLE_BYTES = 4096


def _random_path() -> str:
    token = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
    return f"{token}-noexiste-{random.randint(1000, 9999)}"


def build_baseline(client: HttpClient, base_url: str, probes: int = 2) -> Optional[Baseline]:
    """Construye la linea base pidiendo rutas aleatorias inexistentes."""
    base_url = base_url.rstrip("/")
    responses = []
    for _ in range(probes):
        resp = client.get(f"{base_url}/{_random_path()}")
        if resp.ok:
            responses.append(resp)
    if not responses:
        return None
    ref = responses[0]
    return Baseline(status=ref.status,
                    length=ref.length,
                    sample=ref.text[:SAMPLE_BYTES])


def _similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b).ratio()


@dataclass
class Verdict:
    is_finding: bool
    confidence: float          # 0.0 - 1.0
    reason: str
    signature_matched: bool = False


def classify(resp: HttpResponse, path: str, baseline: Optional[Baseline]) -> Verdict:
    """Decide si una respuesta corresponde a un hallazgo real."""
    if not resp.ok:
        return Verdict(False, 0.0, f"error de red: {resp.error}")

    # 404/403/410 explicitos: no hay exposicion.
    if resp.status in (404, 410):
        return Verdict(False, 0.0, f"codigo {resp.status} (no existe)")
    if resp.status == 403:
        return Verdict(False, 0.2, "codigo 403 (prohibido): existe pero sin acceso")

    if resp.status not in (200, 206):
        return Verdict(False, 0.1, f"codigo {resp.status} no concluyente")

    # Confirmacion por firma de contenido (maxima confianza).
    sig = CONTENT_SIGNATURES.get(path)
    if sig and sig.search(resp.text):
        return Verdict(True, 0.98,
                       "contenido coincide con la firma esperada",
                       signature_matched=True)

    # Comparacion con la linea base para detectar soft-404.
    if baseline and baseline.status == resp.status:
        sim = _similarity(baseline.sample, resp.text[:SAMPLE_BYTES])
        if sim >= SIMILARITY_THRESHOLD:
            return Verdict(False, round(1 - sim, 2),
                           f"soft-404: similitud {sim:.2f} con la linea base")
        # Respuesta distinta de la linea base: probable hallazgo.
        return Verdict(True, round(sim_to_conf(sim), 2),
                       f"200 OK y difiere de la linea base (similitud {sim:.2f})")

    # Sin linea base utilizable: 200 OK se acepta con confianza moderada.
    if resp.length == 0:
        return Verdict(False, 0.1, "200 OK pero cuerpo vacio")
    return Verdict(True, 0.5, "200 OK sin linea base de referencia")


def sim_to_conf(sim: float) -> float:
    """Cuanto menos se parece a la linea base, mas confianza en el hallazgo."""
    return max(0.5, min(0.95, 1 - sim))
