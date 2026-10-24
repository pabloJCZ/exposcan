"""Cliente HTTP compartido por todos los modulos de ExpoScan.

Centraliza la configuracion de peticiones (timeout, cabeceras, control de
redirecciones y verificacion TLS) para que el resto de modulos no repitan
esa logica. Se apoya en 'requests', que es sincrono; la concurrencia la
aporta el enumerador mediante un pool de hilos.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# User-Agent identificable: en una auditoria autorizada es buena practica que
# el trafico sea atribuible y no se intente camuflar como un navegador real.
DEFAULT_UA = "ExpoScan/1.0 (+auditoria-autorizada)"


@dataclass
class HttpResponse:
    """Respuesta normalizada para uso interno de la herramienta."""
    url: str
    status: int
    body: bytes
    headers: dict
    elapsed_ms: float
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def text(self) -> str:
        try:
            return self.body.decode("utf-8", errors="replace")
        except Exception:
            return ""

    @property
    def length(self) -> int:
        return len(self.body)


@dataclass
class HttpClient:
    timeout: float = 8.0
    verify_tls: bool = True
    follow_redirects: bool = False
    user_agent: str = DEFAULT_UA
    max_body: int = 2_000_000  # 2 MB; evita descargar backups enormes enteros
    delay: float = 0.0         # pausa entre peticiones (cortesia / rate-limit)
    _session: requests.Session = field(default=None, repr=False)

    def __post_init__(self):
        self._session = requests.Session()
        retry = Retry(total=1, backoff_factor=0.3,
                      status_forcelist=[502, 503, 504])
        adapter = HTTPAdapter(max_retries=retry, pool_maxsize=50)
        self._session.mount("http://", adapter)
        self._session.mount("https://", adapter)
        self._session.headers.update({"User-Agent": self.user_agent})

    def get(self, url: str) -> HttpResponse:
        if self.delay:
            time.sleep(self.delay)
        start = time.perf_counter()
        try:
            resp = self._session.get(
                url,
                timeout=self.timeout,
                allow_redirects=self.follow_redirects,
                verify=self.verify_tls,
                stream=True,
            )
            body = resp.raw.read(self.max_body, decode_content=True) or b""
            elapsed = (time.perf_counter() - start) * 1000
            return HttpResponse(
                url=url,
                status=resp.status_code,
                body=body,
                headers=dict(resp.headers),
                elapsed_ms=round(elapsed, 1),
            )
        except requests.exceptions.SSLError as exc:
            return self._err(url, start, f"ssl_error: {exc}")
        except requests.exceptions.ConnectionError as exc:
            return self._err(url, start, f"connection_error: {exc}")
        except requests.exceptions.Timeout:
            return self._err(url, start, "timeout")
        except requests.exceptions.RequestException as exc:
            return self._err(url, start, f"request_error: {exc}")

    @staticmethod
    def _err(url: str, start: float, msg: str) -> HttpResponse:
        elapsed = (time.perf_counter() - start) * 1000
        return HttpResponse(url=url, status=0, body=b"", headers={},
                            elapsed_ms=round(elapsed, 1), error=msg)

    def close(self):
        if self._session:
            self._session.close()
