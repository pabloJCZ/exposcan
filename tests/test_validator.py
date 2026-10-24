"""Tests de la validacion anti-falso-positivo y firmas de contenido."""
from exposcan.core.http_client import HttpResponse
from exposcan.core.validator import Baseline, classify


def _resp(status=200, body=b"", url="http://x/y"):
    return HttpResponse(url=url, status=status, body=body, headers={}, elapsed_ms=1.0)


def test_404_no_es_hallazgo():
    v = classify(_resp(404, b"nope"), "backup.zip", None)
    assert v.is_finding is False


def test_firma_env_confirma_hallazgo():
    body = b"APP_KEY=abc\nDB_PASSWORD=secreta\n"
    v = classify(_resp(200, body), ".env", None)
    assert v.is_finding is True
    assert v.signature_matched is True
    assert v.confidence >= 0.9


def test_soft404_se_descarta():
    generic = b"<html><body>Pagina no encontrada, vuelve al inicio</body></html>"
    baseline = Baseline(status=200, length=len(generic),
                        sample=generic.decode())
    # Una ruta inexistente devuelve exactamente la misma pagina generica
    v = classify(_resp(200, generic), "noexiste.zip", baseline)
    assert v.is_finding is False
    assert "soft-404" in v.reason


def test_200_distinto_de_baseline_es_hallazgo():
    baseline = Baseline(status=200, length=50, sample="pagina generica de error " * 2)
    real = b"CREATE TABLE usuarios; INSERT INTO usuarios VALUES (1);"
    v = classify(_resp(200, real), "dump.sql", baseline)
    assert v.is_finding is True


def test_403_existe_pero_sin_acceso():
    v = classify(_resp(403, b"forbidden"), "admin/", None)
    assert v.is_finding is False
    assert v.confidence > 0
