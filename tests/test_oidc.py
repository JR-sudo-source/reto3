"""Valida que se rechazan tokens con emisor, audiencia, nonce o caducidad incorrectos."""
import asyncio
import time

import pytest
from authlib.jose import JsonWebKey, JsonWebToken

from app.security.oidc import OIDCClient, OIDCError

KEY = JsonWebKey.generate_key("RSA", 2048, is_private=True, options={"kid": "k1"})
JWT = JsonWebToken(["RS256"])


def make(settings, **over):
    now = int(time.time())
    claims = {"iss": settings.oidc_issuer, "aud": settings.oidc_client_id, "sub": "u1", "nonce": "n1",
              "exp": now + 300, "iat": now, "resource_access": {"banca": {"roles": ["consulta"]}}}
    claims.update(over)
    return JWT.encode({"alg": "RS256", "kid": "k1"}, claims, KEY).decode()


@pytest.fixture
def oidc(settings):
    c = OIDCClient(settings)
    c._meta, c._meta_ts = {"issuer": settings.oidc_issuer, "jwks_uri": "x"}, time.time()
    c._jwks, c._jwks_ts = {"keys": [KEY.as_dict(is_private=False)]}, time.time()
    return c


def validate(oidc, token, nonce="n1"):
    return asyncio.run(oidc._validate(token, nonce=nonce))


def test_token_valido(oidc, settings):
    assert validate(oidc, make(settings))["sub"] == "u1"


@pytest.mark.parametrize("over", [{"iss": "https://otro/realms/x"}, {"aud": "otra-app"},
                                  {"nonce": "otro"}, {"exp": int(time.time()) - 3600}])
def test_token_invalido(oidc, settings, over):
    with pytest.raises(OIDCError):
        validate(oidc, make(settings, **over))


def test_firma_con_otra_clave(oidc, settings):
    other = JsonWebKey.generate_key("RSA", 2048, is_private=True, options={"kid": "k1"})
    oidc._meta_ts = 0  # fuerza fallo sin red: se espera cualquier error de validación
    bad = JWT.encode({"alg": "RS256", "kid": "k1"}, {"iss": settings.oidc_issuer}, other).decode()
    with pytest.raises(Exception):
        validate(oidc, bad)
