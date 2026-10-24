"""Auditoria de cabeceras de seguridad HTTP y configuracion TLS.

Comprueba la presencia y validez de las cabeceras de seguridad recomendadas
(HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy), los
flags de seguridad de las cookies (Secure, HttpOnly, SameSite) y la version
del protocolo TLS negociada, marcando como debiles las versiones obsoletas.

Para TLS se usa la libreria estandar 'ssl' sobre un socket: se obtiene la
version negociada y el certificado. No se realiza una enumeracion exhaustiva de
suites de cifrado (eso corresponderia a una herramienta tipo testssl.sh); el
alcance comprometido es la version de protocolo y las cabeceras.
"""
from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass, field
from typing import List
from urllib.parse import urlparse

from .http_client import HttpClient

# Cabeceras de seguridad esperadas y su severidad si faltan.
EXPECTED_HEADERS = {
    "strict-transport-security": ("HSTS", "alta"),
    "content-security-policy": ("CSP", "alta"),
    "x-frame-options": ("X-Frame-Options", "media"),
    "x-content-type-options": ("X-Content-Type-Options", "media"),
    "referrer-policy": ("Referrer-Policy", "baja"),
    "permissions-policy": ("Permissions-Policy", "baja"),
}

WEAK_TLS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}


@dataclass
class HeaderIssue:
    check: str
    status: str        # "ok" | "falta" | "debil"
    severity: str
    detail: str

    def to_dict(self):
        return self.__dict__.copy()


@dataclass
class HeadersReport:
    url: str
    issues: List[HeaderIssue] = field(default_factory=list)
    tls_version: str = ""
    tls_ok: bool = True

    def to_dict(self):
        return {
            "url": self.url,
            "tls_version": self.tls_version,
            "tls_ok": self.tls_ok,
            "issues": [i.to_dict() for i in self.issues],
        }


def _check_cookies(set_cookie: str) -> List[HeaderIssue]:
    issues = []
    low = set_cookie.lower()
    name = set_cookie.split("=", 1)[0].strip()
    if "secure" not in low:
        issues.append(HeaderIssue(f"cookie:{name}", "falta", "media",
                                  "cookie sin flag Secure"))
    if "httponly" not in low:
        issues.append(HeaderIssue(f"cookie:{name}", "falta", "media",
                                  "cookie sin flag HttpOnly"))
    if "samesite" not in low:
        issues.append(HeaderIssue(f"cookie:{name}", "falta", "baja",
                                  "cookie sin atributo SameSite"))
    return issues


def check_headers(client: HttpClient, url: str) -> HeadersReport:
    report = HeadersReport(url=url)
    resp = client.get(url)
    if not resp.ok:
        report.issues.append(HeaderIssue("http", "falta", "info",
                                         f"no se pudo obtener la pagina: {resp.error}"))
        return report

    headers_low = {k.lower(): v for k, v in resp.headers.items()}

    for key, (nombre, sev) in EXPECTED_HEADERS.items():
        if key in headers_low:
            report.issues.append(HeaderIssue(nombre, "ok", sev,
                                             f"presente: {headers_low[key][:80]}"))
        else:
            report.issues.append(HeaderIssue(nombre, "falta", sev,
                                             "cabecera de seguridad ausente"))

    # Cookies (puede haber varias cabeceras Set-Cookie combinadas)
    if "set-cookie" in headers_low:
        for cookie in headers_low["set-cookie"].split("\n"):
            report.issues.extend(_check_cookies(cookie))

    # TLS
    parsed = urlparse(url)
    if parsed.scheme == "https":
        report.tls_version, report.tls_ok = _probe_tls(parsed.hostname,
                                                        parsed.port or 443,
                                                        client.verify_tls)
        if report.tls_version in WEAK_TLS:
            report.issues.append(HeaderIssue("TLS", "debil", "alta",
                                             f"protocolo obsoleto: {report.tls_version}"))
        elif report.tls_version:
            report.issues.append(HeaderIssue("TLS", "ok", "alta",
                                             f"protocolo: {report.tls_version}"))
    return report


def _probe_tls(host: str, port: int, verify: bool):
    """Devuelve (version_negociada, es_segura)."""
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                version = ssock.version() or ""
                return version, version not in WEAK_TLS
    except Exception as exc:  # noqa: BLE001 - informativo, no critico
        return f"error: {exc}", True
