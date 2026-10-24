"""Test del modulo de cabeceras: detecta ausencias y cookies inseguras."""
from exposcan.core.headers import _check_cookies, EXPECTED_HEADERS


def test_cookie_sin_flags_genera_tres_avisos():
    issues = _check_cookies("PHPSESSID=abc123")
    tipos = {i.detail for i in issues}
    assert any("Secure" in t for t in tipos)
    assert any("HttpOnly" in t for t in tipos)
    assert any("SameSite" in t for t in tipos)


def test_cookie_segura_no_genera_avisos():
    issues = _check_cookies("sid=abc; Secure; HttpOnly; SameSite=Strict")
    assert issues == []


def test_hsts_y_csp_son_severidad_alta():
    assert EXPECTED_HEADERS["strict-transport-security"][1] == "alta"
    assert EXPECTED_HEADERS["content-security-policy"][1] == "alta"
