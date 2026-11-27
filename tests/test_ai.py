"""Tests de la capa de IA: deteccion de secretos, triage offline y expansion."""
from exposcan.core.enumerator import Finding
from exposcan.ai.provider import OfflineProvider, get_provider
from exposcan.ai import triage as triage_mod
from exposcan.ai import expansion as expansion_mod


def _finding(path, preview):
    return Finding(path=path, url="http://x/" + path, status=200, length=len(preview),
                   confidence=0.9, reason="test", signature_matched=True,
                   content_preview=preview)


def test_triage_detecta_secreto_y_marca_critico():
    f = _finding(".env", "DB_PASSWORD=Secreta123\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
    triage_mod.triage([f], OfflineProvider())
    assert f.severity == "critica"
    assert "AWS" in f.ai_notes or "contrasena" in f.ai_notes.lower() or "password" in f.ai_notes.lower()


def test_triage_sin_secreto_no_es_critico():
    f = _finding("robots.txt", "User-agent: *\nDisallow:")
    triage_mod.triage([f], OfflineProvider())
    assert f.severity != "critica"


def test_categorizacion_git():
    f = _finding(".git/config", "[core]\nrepositoryformatversion = 0")
    triage_mod.triage([f], OfflineProvider())
    assert f.category == "repositorio_git"


def test_deteccion_tecnologia_wordpress():
    techs = expansion_mod.detect_tech({"X-Powered-By": "PHP"}, "algo wp-content algo")
    assert "wordpress" in techs or "php" in techs


def test_expansion_sanea_rutas_peligrosas():
    # El fallback offline nunca debe devolver rutas con saltos o dominios
    paths = expansion_mod.expand(["laravel"], set(), OfflineProvider())
    assert all(".." not in p and "://" not in p for p in paths)
    assert len(paths) > 0


def test_provider_auto_cae_a_offline_sin_credenciales(monkeypatch):
    monkeypatch.delenv("EXPOSCAN_AI_KEY", raising=False)
    p = get_provider("api")  # pide api pero no hay clave
    assert p.name == "offline"


# --- Validacion del comportamiento del LLM (salida no confiable) ---
class _FakeLLM(OfflineProvider):
    """Proveedor LLM simulado para probar el manejo de respuestas."""
    name = "fake"
    is_llm = True

    def __init__(self, respuesta):
        self._r = respuesta

    def complete(self, system, user):
        return self._r


def test_llm_respuesta_valida_se_usa():
    # Contenido sin secretos: la decision del LLM se respeta tal cual
    f = _finding("config.json", '{"debug": true, "feature_flags": ["beta"]}')
    prov = _FakeLLM('{"severidad": "alta", "secretos": [], "motivo": "config"}')
    triage_mod.triage([f], prov)
    assert f.severity == "alta"
    assert f.ai_source == "llm"


def test_llm_respuesta_corrupta_cae_a_offline_sin_romper():
    # El modelo devuelve texto no-JSON o una severidad inventada: debe ignorarse
    f = _finding(".env", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
    prov = _FakeLLM("lo siento, no puedo ayudar con eso ```")
    triage_mod.triage([f], prov)           # no debe lanzar excepcion
    assert f.severity in ("critica", "alta", "media", "baja", "info")
    assert f.severity == "critica"          # el fallback offline detecta el secreto


def test_llm_severidad_invalida_se_rechaza():
    f = _finding("robots.txt", "User-agent: *")
    prov = _FakeLLM('{"severidad": "EXTREMA", "secretos": [], "motivo": "x"}')
    triage_mod.triage([f], prov)
    assert f.severity != "EXTREMA"          # se descarta y usa el fallback
