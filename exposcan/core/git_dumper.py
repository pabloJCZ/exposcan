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

import os
import re
import zlib
from dataclasses import dataclass, field
from typing import List, Set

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
    message: str = ""


def is_git_exposed(client: HttpClient, base_url: str) -> bool:
    resp = client.get(f"{base_url.rstrip('/')}/.git/HEAD")
    return resp.ok and resp.status == 200 and resp.text.strip().startswith("ref:")


class GitDumper:
    def __init__(self, client: HttpClient, base_url: str, out_dir: str):
        self.client = client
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

    def _walk_commit(self, raw: bytes, found: List[str]):
        text = raw.decode("utf-8", "replace")
        # tree
        for m in re.finditer(r"^tree ([0-9a-f]{40})", text, re.MULTILINE):
            self._walk_object(m.group(1), found)
        # parents
        for m in re.finditer(r"^parent ([0-9a-f]{40})", text, re.MULTILINE):
            self._walk_object(m.group(1), found)

    def _walk_tree(self, raw: bytes, found: List[str], prefix: str = ""):
        # Entradas: "<modo> <nombre>\0<20 bytes sha>"
        i = 0
        while i < len(raw):
            sp = raw.index(b" ", i)
            mode = raw[i:sp].decode()
            nul = raw.index(b"\x00", sp)
            name = raw[sp + 1:nul].decode("utf-8", "replace")
            sha = raw[nul + 1:nul + 21].hex()
            i = nul + 21
            path = os.path.join(prefix, name)
            if mode.startswith("4"):   # subdirectorio (tree)
                self._walk_object(sha, found, path)
            else:                       # fichero (blob)
                self._walk_object(sha, found, path, is_blob=True)

    def _walk_object(self, sha: str, found: List[str], path: str = "",
                     is_blob: bool = False):
        raw = self._fetch_object(sha)
        if raw is None:
            return
        otype, content = self._parse_header(raw)
        if otype == "commit":
            self._walk_commit(content, found)
        elif otype == "tree":
            self._walk_tree(content, found, path)
        elif otype == "blob" and path:
            out_path = os.path.join(self.out_dir, "reconstruido", path)
            os.makedirs(os.path.dirname(out_path), exist_ok=True)
            with open(out_path, "wb") as fh:
                fh.write(content)
            found.append(path)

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
        for h in hashes:
            self._walk_object(h, found)

        result.objects_recovered = len(self.seen)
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
        return result
