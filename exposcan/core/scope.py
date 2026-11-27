"""Control de alcance: evita escanear por error un sistema de terceros.

ExpoScan es una herramienta ofensiva. Por defecto solo se permite escanear
objetivos claramente propios o de laboratorio (loopback, redes privadas RFC1918,
link-local y dominios reservados para pruebas: .local, .test, .lab, .localhost,
.internal). Para cualquier otro objetivo hay que declarar explicitamente la
autorizacion con --autorizado, que queda registrada en el informe.

No es una barrera tecnica infranqueable (quien quiera puede pasar el flag); su
funcion es impedir el error humano mas comun: lanzar el escaneo contra el
dominio equivocado o contra produccion de un tercero.
"""
from __future__ import annotations

import ipaddress
import socket
from typing import Tuple
from urllib.parse import urlparse

LAB_SUFFIXES = (".local", ".test", ".lab", ".localhost", ".internal", ".example")


def _is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_loopback or addr.is_private or addr.is_link_local


def classify_target(url: str, resolve: bool = True) -> Tuple[bool, str]:
    """Devuelve (es_local_o_laboratorio, explicacion)."""
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return False, "URL sin host"
    if host == "localhost" or host.endswith(LAB_SUFFIXES):
        return True, f"{host}: dominio local/de pruebas"
    if _is_private_ip(host):
        return True, f"{host}: IP local o privada"
    if resolve:
        try:
            ips = {info[4][0] for info in socket.getaddrinfo(host, None)}
        except OSError:
            return False, f"{host}: no se pudo resolver"
        if ips and all(_is_private_ip(i) for i in ips):
            return True, f"{host}: resuelve solo a IPs privadas ({', '.join(sorted(ips))})"
        return False, f"{host}: resuelve a IP(s) publica(s) ({', '.join(sorted(ips))})"
    return False, f"{host}: objetivo publico"
