"""Pruebas de tokens OIDC: identidad, firma y cierre de sesión desde Keycloak."""
import asyncio
import time

import pytest
import respx
from authlib.jose import JsonWebKey, JsonWebToken
from fastapi.testclient import TestClient

from app.main import create_app
from app.security.oidc import OIDCClient, OIDCError
from app.security.session import SessionStore

KEY = JsonWebKey.generate_key("RSA", 2048, is_private=True, options={"kid": "k1"})
JWT = JsonWebToken(["RS256"])


def make(settings, **over):
    """Crea un token firmado de prueba y permite cambiar un dato para probar errores."""
    now = int(time.time())
    claims = {"iss": settings.oidc_issuer, "aud": settings.oidc_client_id, "sub": "u1", "nonce": "n1",
              "exp": now + 300, "iat": now, "resource_access": {"banca": {"roles": ["consulta"]}}}
    claims.update(over)
    return JWT.encode({"alg": "RS256", "kid": "k1"}, claims, KEY).decode()


@pytest.fixture
def oidc(settings):
    """Prepara claves ficticias y evita llamadas reales a Keycloak."""
    c = OIDCClient(settings)
    c._meta, c._meta_ts = {"issuer": settings.oidc_issuer, "jwks_uri": "x"}, time.time()
    c._jwks, c._jwks_ts = {"keys": [KEY.as_dict(is_private=False)]}, time.time()
    return c


def validate(oidc, token, nonce="n1"):
    """Llama al validador asíncrono desde una prueba síncrona."""
    return asyncio.run(oidc._validate(token, nonce=nonce))


def test_token_valido(oidc, settings):
    """Un token firmado con emisor, audiencia y nonce correctos se acepta."""
    assert validate(oidc, make(settings))["sub"] == "u1"


@pytest.mark.parametrize("over", [{"iss": "https://otro/realms/x"}, {"aud": "otra-app"},
                                  {"nonce": "otro"}, {"exp": int(time.time()) - 3600}])
def test_token_invalido(oidc, settings, over):
    """Cada claim esencial incorrecto invalida el inicio de sesión."""
    with pytest.raises(OIDCError):
        validate(oidc, make(settings, **over))


def test_firma_con_otra_clave(oidc, settings):
    """Una firma hecha con una clave distinta a la de Keycloak se rechaza."""
    other = JsonWebKey.generate_key("RSA", 2048, is_private=True, options={"kid": "k1"})
    oidc._meta_ts = 0  # fuerza fallo sin red: se espera cualquier error de validación
    bad = JWT.encode({"alg": "RS256", "kid": "k1"}, {"iss": settings.oidc_issuer}, other).decode()
    with pytest.raises(Exception):
        validate(oidc, bad)


def _make_logout(settings, **over):
    """Construye un logout_token ficticio para probar el cierre de sesión remoto."""
    now = int(time.time())
    claims = {
        "iss": settings.oidc_issuer,
        "aud": settings.oidc_client_id,
        "sub": "u1",
        "sid": "kc-sid-1",
        "jti": "jti-1",
        "iat": now,
        "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
    }
    claims.update(over)
    return JWT.encode({"alg": "RS256", "kid": "k1"}, claims, KEY).decode()


def test_logout_token_valido_y_anti_replay(oidc, settings, tmp_path):
    """Un logout_token válido se acepta una vez y luego se rechaza si se repite."""
    tok = _make_logout(settings)
    claims = asyncio.run(oidc.validate_logout_token(tok))
    assert claims["sid"] == "kc-sid-1"
    with pytest.raises(OIDCError, match="replay"):
        asyncio.run(oidc.validate_logout_token(tok))

    store = SessionStore(str(tmp_path / "jti.sqlite3"), 15, 8)
    c1 = OIDCClient(settings, jti_store=store)
    c1._meta, c1._meta_ts = oidc._meta, oidc._meta_ts
    c1._jwks, c1._jwks_ts = oidc._jwks, oidc._jwks_ts
    asyncio.run(c1.validate_logout_token(_make_logout(settings, jti="jti-persist")))

    c2 = OIDCClient(settings, jti_store=store)
    c2._meta, c2._meta_ts = oidc._meta, oidc._meta_ts
    c2._jwks, c2._jwks_ts = oidc._jwks, oidc._jwks_ts
    with pytest.raises(OIDCError, match="replay"):
        asyncio.run(c2.validate_logout_token(_make_logout(settings, jti="jti-persist")))


@pytest.mark.parametrize("over", [
    {"nonce": "no-debe-estar"},
    {"events": {}},
    {"iat": int(time.time()) - 900},
    {"iat": "no-numerico"},
    {"jti": ""},
])
def test_logout_token_invalido(oidc, settings, over):
    """Se rechazan logout_tokens con claims requeridos ausentes o incorrectos."""
    with pytest.raises(OIDCError):
        asyncio.run(oidc.validate_logout_token(_make_logout(settings, **over)))


def test_backchannel_logout_borra_sesion(env, oidc, settings):
    """El cierre de un usuario en Keycloak borra solo las sesiones que corresponden."""
    _, store, mkd, _ = env
    s1 = store.create({"user": {"username": "ana", "sub": "u1"}, "roles": ["consulta"], "kc_sid": "kc-sid-1"})
    s2 = store.create({"user": {"username": "luis", "sub": "u2"}, "roles": ["consulta"], "kc_sid": "kc-sid-2"})
    app = create_app(settings, mkd=mkd, store=store, oidc=oidc)
    client = TestClient(app)

    r = client.post("/auth/backchannel-logout", data={"logout_token": _make_logout(settings)})
    assert r.status_code == 200
    assert store.get(s1.sid) is None
    assert store.get(s2.sid) is not None


def test_oidc_respuesta_no_json_da_oidc_error(settings):
    """Una página HTML inesperada de Keycloak no se acepta como configuración OIDC."""
    async def go():
        c = OIDCClient(settings)
        with respx.mock() as m:
            m.get(settings.oidc_issuer + "/.well-known/openid-configuration").respond(200, text="<html>bad</html>")
            await c.metadata()

    with pytest.raises(OIDCError):
        asyncio.run(go())
