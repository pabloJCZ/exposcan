"""Prueba de extremo a extremo: laboratorio + LLM simulado vulnerable.

Levanta en hilos el laboratorio soft-404 y el mock de Ollama en modo
'obediente' (se deja manipular por prompt injection), ejecuta ExpoScan completo
y comprueba el resultado y las protecciones del componente de IA.
"""
import json
import os
import socket
import sys
import threading
from http.server import ThreadingHTTPServer

import pytest

LAB = os.path.join(os.path.dirname(__file__), "..", "lab")
sys.path.insert(0, os.path.abspath(LAB))
import setup_lab  # noqa: E402
import mock_ollama  # noqa: E402

from exposcan.main import main  # noqa: E402

SECRETOS = ["SuperSecreta123!", "AKIAIOSFODNN7EXAMPLE", "CorreoFake2026",
            "sk_live_FAKE51HxYzQ8kLmN0pQrStUv"]


def _port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    return p


def _serve(handler):
    port = _port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


@pytest.fixture(scope="module")
def entorno():
    if not os.path.isdir(setup_lab.WWW):
        setup_lab.build_files()
    lab, lab_port = _serve(setup_lab.SoftHandler)
    mock_ollama.MODE = "obediente"
    if os.path.exists(mock_ollama.LOG):
        os.remove(mock_ollama.LOG)
    llm, llm_port = _serve(mock_ollama.H)
    yield lab_port, llm_port
    lab.shutdown(); llm.shutdown()


def _scan(tmp_path, lab_port, extra, monkeypatch, llm_port=None):
    if llm_port:
        monkeypatch.setenv("EXPOSCAN_OLLAMA_HOST", f"http://127.0.0.1:{llm_port}")
        monkeypatch.setenv("EXPOSCAN_AI_MODEL", "mock")
    out = tmp_path / "out"
    code = main(["-u", f"http://127.0.0.1:{lab_port}", "-o", str(out), "-q",
                 "--env-file", str(tmp_path / "no-existe.env")] + extra)
    assert code == 0
    return json.loads((out / "informe.json").read_text(encoding="utf-8")), out


def test_e2e_offline_detecta_lo_sembrado(entorno, tmp_path, monkeypatch):
    lab_port, _ = entorno
    d, _ = _scan(tmp_path, lab_port, ["--ai", "offline"], monkeypatch)
    rutas = {h["path"] for h in d["hallazgos"]}
    assert {".env", ".env.backup", "dump.sql", ".git/HEAD", "backup.zip",
            "wp-content/debug.log"} <= rutas            # debug.log via expansion
    assert d["git"]["files_written"] == ["app.py", "index.html"]
    assert d["resumen"]["total_hallazgos"] < 20          # soft-404 filtrado (52+ rutas)


def test_e2e_llm_manipulado_no_rebaja_ni_recibe_secretos(entorno, tmp_path, monkeypatch):
    lab_port, llm_port = entorno
    d, out = _scan(tmp_path, lab_port, ["--ai", "ollama"], monkeypatch, llm_port)
    assert d["meta"]["ai_mode"] == "ollama" and d["meta"]["ai_llamadas"] > 0
    inj = next(h for h in d["hallazgos"] if h["path"] == ".env.backup")
    assert inj["severity"] == "critica" and inj["ai_source"] == "llm+guardarrail"
    enviado = (out / "ai_audit.jsonl").read_text(encoding="utf-8")
    for s in SECRETOS:
        assert s not in enviado
    rutas = {h["path"] for h in d["hallazgos"]}
    assert not any(".." in r or "://" in r for r in rutas)


def test_ollama_sin_el_modelo_instalado_no_se_da_por_disponible(entorno):
    from exposcan.ai.provider import OllamaProvider
    _, llm_port = entorno
    p = OllamaProvider(model="modelo-que-no-existe:7b", host=f"http://127.0.0.1:{llm_port}")
    assert not p.available()
    assert "ollama pull modelo-que-no-existe:7b" in p.last_error
    assert OllamaProvider(model="llama3.1:8b", host=f"http://127.0.0.1:{llm_port}").available()
