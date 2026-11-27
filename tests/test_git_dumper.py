"""Tests de robustez del reconstructor .git frente a un servidor MALICIOSO.

El objetivo escaneado no es de confianza: puede servir objetos git
manipulados para atacar al auditor. Se construyen objetos git reales en memoria
y se sirven con un cliente HTTP falso.
"""
import hashlib
import os
import sys
import zlib

from exposcan.core.git_dumper import GitDumper
from exposcan.core.http_client import HttpResponse


def obj(otype: str, content: bytes):
    raw = f"{otype} {len(content)}".encode() + b"\x00" + content
    return hashlib.sha1(raw).hexdigest(), zlib.compress(raw)


def tree(entries):
    body = b""
    for mode, name, sha in entries:
        body += f"{mode} {name}".encode() + b"\x00" + bytes.fromhex(sha)
    return obj("tree", body)


class FakeClient:
    def __init__(self, files):
        self.files = files          # ruta relativa a .git -> bytes

    def get(self, url):
        rel = url.split("/.git/", 1)[-1]
        body = self.files.get(rel)
        if body is None:
            return HttpResponse(url, 404, b"", {}, 0.0)
        return HttpResponse(url, 200, body, {}, 0.0)


def _serve(objs, head_sha):
    files = {"HEAD": b"ref: refs/heads/master\n",
             "refs/heads/master": head_sha.encode() + b"\n"}
    for sha, data in objs:
        files[f"objects/{sha[:2]}/{sha[2:]}"] = data
    return FakeClient(files)


def test_path_traversal_bloqueado(tmp_path):
    ok_sha, ok = obj("blob", b"legitimo")
    evil_sha, evil = obj("blob", b"PWNED")
    t_sha, t = tree([("100644", "app.py", ok_sha),
                     ("100644", "../../../escapado.txt", evil_sha),
                     ("100644", "/tmp/absoluto.txt", evil_sha)])
    c_sha, c = obj("commit", f"tree {t_sha}\n\nmsg\n".encode())
    out = tmp_path / "salida"
    res = GitDumper(_serve([(ok_sha, ok), (evil_sha, evil), (t_sha, t), (c_sha, c)], c_sha),
                    "http://x", str(out)).dump()
    assert res.files_written == ["app.py"]
    assert len(res.rejected_paths) >= 1
    # nada se escribio fuera de la carpeta de salida
    assert not (tmp_path / "escapado.txt").exists()
    for root, _, files in os.walk(tmp_path):
        assert str(out) in root or not files


def test_objeto_manipulado_se_descarta(tmp_path):
    real_sha, _ = obj("blob", b"original")
    _, falso = obj("blob", b"contenido sustituido por el servidor")
    t_sha, t = tree([("100644", "a.txt", real_sha)])
    c_sha, c = obj("commit", f"tree {t_sha}\n\nm\n".encode())
    res = GitDumper(_serve([(real_sha, falso), (t_sha, t), (c_sha, c)], c_sha),
                    "http://x", str(tmp_path)).dump()
    assert res.integrity_failures == 1
    assert res.files_written == []


def test_historial_largo_no_agota_la_pila(tmp_path):
    b_sha, b = obj("blob", b"x")
    t_sha, t = tree([("100644", "f.txt", b_sha)])
    objs = [(b_sha, b), (t_sha, t)]
    parent = None
    n = sys.getrecursionlimit() + 500      # mas commits que el limite de recursion
    for i in range(n):
        body = f"tree {t_sha}\n" + (f"parent {parent}\n" if parent else "") + f"\nc{i}\n"
        parent, data = obj("commit", body.encode())
        objs.append((parent, data))
    res = GitDumper(_serve(objs, parent), "http://x", str(tmp_path)).dump()
    assert res.files_written == ["f.txt"]
    assert res.objects_recovered == n + 2
