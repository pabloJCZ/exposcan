"""Tests de la carga de configuracion (.env)."""
import os

from exposcan.config import parse_env, load_dotenv
from exposcan.ai.provider import get_provider


def test_parse_env_formatos():
    d = parse_env('# comentario\nEXPOSCAN_AI_MODE=offline\n'
                  'export EXPOSCAN_AI_MODEL="llama3.1"\n'
                  "EXPOSCAN_AI_PROVIDER='openai'  \n"
                  "EXPOSCAN_AI_TIMEOUT=90 # segundos\n"
                  "OTRA_VAR=noseCarga\n")
    assert d == {"EXPOSCAN_AI_MODE": "offline", "EXPOSCAN_AI_MODEL": "llama3.1",
                 "EXPOSCAN_AI_PROVIDER": "openai", "EXPOSCAN_AI_TIMEOUT": "90"}


def test_load_dotenv_no_pisa_entorno(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("EXPOSCAN_AI_MODE=api\nEXPOSCAN_AI_MODEL=modelo-env\n")
    monkeypatch.setenv("EXPOSCAN_AI_MODE", "offline")   # definido por el usuario
    monkeypatch.delenv("EXPOSCAN_AI_MODEL", raising=False)
    load_dotenv(str(env))
    assert os.environ["EXPOSCAN_AI_MODE"] == "offline"   # prioridad al entorno
    assert os.environ["EXPOSCAN_AI_MODEL"] == "modelo-env"


def test_dotenv_con_clave_activa_api(tmp_path, monkeypatch):
    # Reproduce el bug de la v1.0: la clave en .env no llegaba al proveedor
    for k in ("EXPOSCAN_AI_KEY", "EXPOSCAN_AI_PROVIDER", "EXPOSCAN_AI_MODEL"):
        monkeypatch.delenv(k, raising=False)
    env = tmp_path / ".env"
    env.write_text("EXPOSCAN_AI_KEY=clave-de-prueba-no-real\n")
    load_dotenv(str(env))
    assert get_provider("api").name == "api"
    monkeypatch.delenv("EXPOSCAN_AI_KEY")
