"""Enumeracion concurrente de rutas candidatas.

Lanza peticiones HTTP a cada ruta del diccionario usando un pool de hilos y
delega en el validador la decision sobre si cada respuesta es un hallazgo real.
Se usa ThreadPoolExecutor (en lugar de asyncio) por simplicidad: el cuello de
botella es la espera de red y los hilos la cubren bien para este volumen.
"""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from .http_client import HttpClient
from .validator import Baseline, Verdict, classify


@dataclass
class Finding:
    path: str
    url: str
    status: int
    length: int
    confidence: float
    reason: str
    signature_matched: bool
    content_preview: str = ""
    category: str = "archivo_expuesto"
    severity: str = "info"      # lo fija despues el triage
    ai_notes: str = ""
    ai_source: str = ""         # "reglas" | "llm" | "llm+guardarrail"

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        return d


def load_wordlist(path: str) -> List[str]:
    entries = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            entries.append(line.lstrip("/"))
    return entries


@dataclass
class Enumerator:
    client: HttpClient
    threads: int = 20
    preview_bytes: int = 240
    progress_cb: Optional[Callable[[int, int], None]] = None
    _done: int = field(default=0, init=False)

    def scan(self, base_url: str, paths: List[str],
             baseline: Optional[Baseline]) -> List[Finding]:
        base_url = base_url.rstrip("/")
        findings: List[Finding] = []
        total = len(paths)
        self._done = 0

        def probe(path: str):
            url = f"{base_url}/{path}"
            resp = self.client.get(url)
            verdict: Verdict = classify(resp, path, baseline)
            return path, url, resp, verdict

        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = {pool.submit(probe, p): p for p in paths}
            for fut in as_completed(futures):
                path, url, resp, verdict = fut.result()
                self._done += 1
                if self.progress_cb:
                    self.progress_cb(self._done, total)
                if verdict.is_finding:
                    findings.append(Finding(
                        path=path,
                        url=url,
                        status=resp.status,
                        length=resp.length,
                        confidence=verdict.confidence,
                        reason=verdict.reason,
                        signature_matched=verdict.signature_matched,
                        content_preview=resp.text[:self.preview_bytes],
                    ))
        findings.sort(key=lambda f: f.confidence, reverse=True)
        return findings
