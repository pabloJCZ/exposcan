"""Deteccion y reconstruccion de repositorios .git expuestos.

Cuando un servidor sirve el directorio .git/ de forma accesible, es posible
reconstruir el codigo fuente. Este modulo:

1. Confirma la exposicion pidiendo .git/HEAD.
2. Recolecta las referencias (HEAD, refs, packed-refs, logs) para obtener los
   hashes de commit conocidos.
3. Descarga los objetos sueltos (.git/objects/xx/resto), los descomprime con
   zlib y los interpreta (commit -> tree -> blob), siguiendo el grafo.
4. Escribe los blobs reconstruidos en un directorio de salida.

Limitacion conocida y documentada: se reconstruyen objetos SUELTOS (loose).
Si el repositorio solo expone packfiles (.git/objects/pack/*.pack), este modulo
los detecta y avisa, pero su desempaquetado completo queda fuera del alcance de
esta entrega.
"""
from __future__ import annotations

import hashlib
import os
import re
import zlib
from dataclasses import dataclass, field
from typing import List, Set, Tuple

from .http_client import HttpClient

HASH_RE = re.compile(r"\b[0-9a-f]{40}\b")
REF_FILES = ["HEAD", "ORIG_HEAD", "config", "packed-refs",
             "logs/HEAD", "refs/heads/master", "refs/heads/main",
             "info/refs"]


@dataclass
class GitDumpResult:
    exposed: bool
    objects_recovered: int = 0
    files_written: List[str] = field(default_factory=list)
    packfiles_detected: List[str] = field(default_factory=list)
    rejected_paths: List[str] = field(default_factory=list)   # path traversal bloqueado
    integrity_failures: int = 0
    truncated: bool = False
    message: str = ""


def is_git_exposed(client: HttpClient, base_url: str) -> bool:
    resp = client.get(f"{base_url.rstrip('/')}/.git/HEAD")
    return resp.ok and resp.status == 200 and resp.text.strip().startswith("ref:")


class GitDumper:
    def __init__(self, client: HttpClient, base_url: str, out_dir: str,
                 max_objects: int = 5000):
        self.client = client
        self.max_objects = max_objects
        self.rejected_paths: List[str] = []
        self.integrity_failures = 0
        self.truncated = False
        self.git_url = base_url.rstrip("/") + "/.git"
        self.out_dir = out_dir
        self.seen: Set[str] = set()
        self.objects_dir = os.path.join(out_dir, "objects")
        os.makedirs(self.objects_dir, exist_ok=True)

    # --- descarga y almacenamiento de objetos ---
    def _fetch_object(self, sha: str) -> bytes | None:
        if sha in self.seen:
            return None
        self.seen.add(sha)
        url = f"{self.git_url}/objects/{sha[:2]}/{sha[2:]}"
        resp = self.client.get(url)
        if not resp.ok or resp.status != 200 or not resp.body:
            return None
        try:
            raw = zlib.decompress(resp.body)
        except zlib.error:
            return None
        # Integridad: en git el nombre de un objeto ES el SHA-1 de su contenido.
        # Si no coincide, el servidor esta sirviendo algo distinto: se descarta.
        if hashlib.sha1(raw).hexdigest() != sha:
            self.integrity_failures += 1
            return None
        # Guardamos el objeto comprimido tal cual, replicando la estructura .git
        obj_path = os.path.join(self.objects_dir, sha[:2], sha[2:])
        os.makedirs(os.path.dirname(obj_path), exist_ok=True)
        with open(obj_path, "wb") as fh:
            fh.write(resp.body)
        return raw

    @staticmethod
    def _parse_header(raw: bytes):
        # Formato: "<tipo> <tamano>\0<contenido>"
        nul = raw.index(b"\x00")
        header = raw[:nul].decode("ascii", "replace")
        otype, _, _ = header.partition(" ")
        return otype, raw[nul + 1:]

    # --- recorrido ITERATIVO del grafo de objetos ---
    # En la v1.0 el recorrido era recursivo (commit -> parent -> parent...), y
    # un historial de unos cientos de commits agotaba la pila de Python
    # (RecursionError). Ahora se usa una pila explicita y un limite de objetos.

    def _safe_out_path(self, rel: str) -> str | None:
        """Devuelve la ruta de salida solo si queda DENTRO de reconstruido/.

        Los nombres de fichero vienen del arbol git que sirve el objetivo: son
        entrada no confiable. Un servidor malicioso puede servir un arbol con
        '../../' o rutas absolutas para escribir fuera de la carpeta de salida
        (path traversal contra el propio auditor).
        """
        root = os.path.realpath(os.path.join(self.out_dir, "reconstruido"))
        parts = rel.replace("\\", "/").split("/")
        if (not rel or rel.startswith("/") or os.path.isabs(rel)
                or any(p in ("", ".", "..") for p in parts)
                or any(c in rel for c in ("\x00", ":"))):
            return None
        candidate = os.path.realpath(os.path.join(root, *parts))
        if os.path.commonpath([root, candidate]) != root:
            return None
        return candidate

    def _walk(self, seeds: List[str], found: List[str]):
        stack: List[Tuple[str, str, bool]] = [(h, "", False) for h in seeds]
        while stack:
            if len(self.seen) >= self.max_objects:
                self.truncated = True
                break
            sha, path, is_blob = stack.pop()
            raw = self._fetch_object(sha)
            if raw is None:
                continue
            try:
                otype, content = self._parse_header(raw)
            except ValueError:
                continue
            if otype == "commit":
                text = content.decode("utf-8", "replace")
                for m in re.finditer(r"^(?:tree|parent) ([0-9a-f]{40})", text, re.M):
                    stack.append((m.group(1), "", False))
            elif otype == "tree":
                for mode, name, child in self._tree_entries(content):
                    child_path = f"{path}/{name}" if path else name
                    stack.append((child, child_path, not mode.startswith("4")))
            elif otype == "blob" and path:
                out_path = self._safe_out_path(path)
                if out_path is None:
                    self.rejected_paths.append(path[:200])
                    continue
                os.makedirs(os.path.dirname(out_path), exist_ok=True)
                with open(out_path, "wb") as fh:
                    fh.write(content)
                found.append(path)

    @staticmethod
    def _tree_entries(raw: bytes):
        # Entradas: "<modo> <nombre>\0<20 bytes sha>"
        i = 0
        while i < len(raw):
            try:
                sp = raw.index(b" ", i)
                nul = raw.index(b"\x00", sp)
            except ValueError:
                return
            mode = raw[i:sp].decode("ascii", "replace")
            name = raw[sp + 1:nul].decode("utf-8", "replace")
            sha = raw[nul + 1:nul + 21].hex()
            i = nul + 21
            if len(sha) == 40:
                yield mode, name, sha

    def dump(self) -> GitDumpResult:
        result = GitDumpResult(exposed=True)
        hashes: Set[str] = set()

        # 1. Referencias para sembrar hashes de commit.
        for ref in REF_FILES:
            resp = self.client.get(f"{self.git_url}/{ref}")
            if resp.ok and resp.status == 200:
                for h in HASH_RE.findall(resp.text):
                    hashes.add(h)
                # guardar la referencia en disco
                ref_path = os.path.join(self.out_dir, ref)
                os.makedirs(os.path.dirname(ref_path), exist_ok=True)
                with open(ref_path, "wb") as fh:
                    fh.write(resp.body)

        # 2. Detectar packfiles (fuera de alcance para desempaquetar).
        packinfo = self.client.get(f"{self.git_url}/objects/info/packs")
        if packinfo.ok and packinfo.status == 200:
            for m in re.finditer(r"pack-[0-9a-f]{40}\.pack", packinfo.text):
                result.packfiles_detected.append(m.group(0))

        # 3. Recorrer el grafo de objetos sueltos desde cada hash semilla.
        found: List[str] = []
        self._walk(sorted(hashes), found)

        result.objects_recovered = len(self.seen)
        result.rejected_paths = self.rejected_paths
        result.truncated = self.truncated
        result.integrity_failures = self.integrity_failures
        result.files_written = sorted(set(found))
        if not hashes:
            result.message = ("No se obtuvieron hashes de las referencias; "
                              "el repositorio puede estar vacio o protegido.")
        elif not found and result.packfiles_detected:
            result.message = ("Solo se detectaron packfiles; la reconstruccion "
                              "de objetos sueltos no aplica.")
        else:
            result.message = (f"Reconstruidos {len(set(found))} ficheros a partir "
                              f"de {len(self.seen)} objetos.")
        if self.rejected_paths:
            result.message += (f" AVISO: {len(self.rejected_paths)} ruta(s) "
                               "maliciosa(s) bloqueadas (path traversal).")
        if self.truncated:
            result.message += f" Limite de {self.max_objects} objetos alcanzado."
        return result
