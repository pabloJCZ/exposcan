from exposcan.core.scope import classify_target
from exposcan.main import main


def test_locales_permitidos():
    for u in ("http://127.0.0.1:8000", "http://localhost", "http://10.0.0.5",
              "http://192.168.1.20", "http://tienda.lab", "https://app.test"):
        assert classify_target(u, resolve=False)[0], u


def test_publico_requiere_autorizacion():
    assert not classify_target("https://ejemplo-publico.com", resolve=False)[0]
    assert not classify_target("http://8.8.8.8", resolve=False)[0]


def test_cli_rechaza_publico_sin_flag(capsys):
    code = main(["-u", "http://8.8.8.8", "-q", "--ai", "offline"])
    assert code == 3
    assert "--autorizado" in capsys.readouterr().err
