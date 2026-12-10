"""Login OIDC con Keycloak: intercambia un código y comprueba tokens firmados.
JWKS son las claves públicas de Keycloak; los claims son datos firmados dentro del token."""
import base64
import hashlib
import hmac
import logging
import secrets
import time
from urllib.parse import urlencode

import httpx
from authlib.jose import JsonWebKey, JsonWebToken
from authlib.jose.errors import JoseError

_jwt = JsonWebToken(["RS256", "PS256", "ES256"])  # lista cerrada: nunca "none" ni HS*
log = logging.getLogger("app")


class OIDCError(Exception):
    """Error de autenticación con un código interno que no revela datos sensibles."""

    pass


def _json_dict(r: httpx.Response, err: str) -> dict:
    """Exige que una respuesta OIDC sea un objeto JSON y no una página HTML u otro dato."""
    try:
        data = r.json()
    except ValueError:
        raise OIDCError(err)
    if not isinstance(data, dict):
        raise OIDCError(err)
    return data


def extract_roles(claims, client_id: str) -> set[str]:
    """Lee los roles del cliente banca, no los roles generales del reino Keycloak."""
    roles = ((claims.get("resource_access") or {}).get(client_id) or {}).get("roles") or []
    return {r for r in roles if isinstance(r, str)}


class OIDCClient:
    """Implementa el inicio de sesión OIDC y valida las respuestas firmadas por Keycloak."""

    def __init__(self, settings, transport=None, jti_store=None):
        self.s = settings
        self.issuer = settings.oidc_issuer.rstrip("/")
        self.http = httpx.AsyncClient(timeout=settings.http_timeout, verify=settings.ca_bundle or True,
                                      transport=transport)
        self._meta, self._meta_ts, self._jwks, self._jwks_ts = None, 0.0, None, 0.0
        self._jti_store = jti_store

    async def aclose(self):
        """Libera la conexión HTTP abierta para hablar con Keycloak."""
        await self.http.aclose()

    async def metadata(self) -> dict:
        """Lee y guarda temporalmente las direcciones oficiales que publica Keycloak."""
        if self._meta and time.time() - self._meta_ts < 3600:
            return self._meta
        r = await self.http.get(self.issuer + "/.well-known/openid-configuration")
        if r.status_code >= 400:
            raise OIDCError("discovery_failed")
        meta = _json_dict(r, "discovery_invalid")
        if str(meta.get("issuer", "")).rstrip("/") != self.issuer:
            raise OIDCError("issuer_mismatch")
        for req in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not isinstance(meta.get(req), str) or not meta[req]:
                raise OIDCError("discovery_invalid")
        self._meta, self._meta_ts = meta, time.time()
        return meta

    async def _keys(self, refresh: bool = False):
        """Obtiene las claves públicas con las que se comprueba la firma de los tokens."""
        if refresh or not self._jwks or time.time() - self._jwks_ts > 3600:
            r = await self.http.get((await self.metadata())["jwks_uri"])
            if r.status_code >= 400:
                raise OIDCError("jwks_failed")
            jwks = _json_dict(r, "jwks_invalid")
            if not isinstance(jwks.get("keys"), list):
                raise OIDCError("jwks_invalid")
            self._jwks, self._jwks_ts = jwks, time.time()
        return JsonWebKey.import_key_set(self._jwks)

    async def start(self, *, prompt: str | None = None) -> tuple[str, dict]:
        """Inicia el login; devuelve la URL de Keycloak y los valores que luego validará el callback."""
        meta = await self.metadata()
        # PKCE añade una prueba secreta que solo esta aplicación conoce al intercambiar el código.
        state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(64)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        params = {
            "response_type": "code", "client_id": self.s.oidc_client_id, "redirect_uri": self.s.redirect_uri,
            "scope": "openid profile email", "state": state, "nonce": nonce,
            "code_challenge": challenge, "code_challenge_method": "S256",
        }
        if prompt in ("login", "select_account"):
            params["prompt"] = prompt
        return meta["authorization_endpoint"] + "?" + urlencode(params), {
            "state": state, "nonce": nonce, "verifier": verifier}

    async def _decode(self, raw: str):
        """Comprueba la firma del token y vuelve a descargar claves si Keycloak las rotó."""
        for refresh in (False, True):  # reintento único por rotación de claves
            try:
                return _jwt.decode(raw, await self._keys(refresh))
            except (JoseError, ValueError):
                if refresh:
                    raise OIDCError("bad_signature")
        raise OIDCError("bad_signature")

    async def _validate(self, raw: str, *, nonce: str | None, access: bool = False):
        """Comprueba los datos que permiten confiar en un token OIDC."""
        claims = await self._decode(raw)
        try:
            claims.validate(leeway=30)  # exp / nbf / iat
        except JoseError:
            raise OIDCError("claims_invalid")
        # "exp" es la caducidad e "iss" identifica quién emitió el token.
        if "exp" not in claims or str(claims.get("iss", "")).rstrip("/") != self.issuer:
            raise OIDCError("claims_invalid")
        cid = self.s.oidc_client_id
        if access:
            if claims.get("azp") != cid:
                raise OIDCError("azp_invalid")
            return claims
        aud = claims.get("aud")
        auds = [aud] if isinstance(aud, str) else list(aud or [])
        if cid not in auds or (len(auds) > 1 and claims.get("azp") != cid):
            raise OIDCError("aud_invalid")
        # El nonce enlaza este token con la solicitud de login iniciada por este navegador.
        if not nonce or not hmac.compare_digest(str(claims.get("nonce", "")).encode(), nonce.encode()):
            raise OIDCError("nonce_invalid")
        if not claims.get("sub"):
            raise OIDCError("sub_missing")
        return claims

    async def finish(self, code: str, saved: dict) -> dict:
        """Canjea el código del navegador y devuelve identidad y roles ya comprobados."""
        meta = await self.metadata()
        r = await self.http.post(
            meta["token_endpoint"],
            data={"grant_type": "authorization_code", "code": code, "redirect_uri": self.s.redirect_uri,
                  "code_verifier": saved["verifier"], "client_id": self.s.oidc_client_id},
            auth=(self.s.oidc_client_id, self.s.oidc_client_secret.get_secret_value()),
        )
        if r.status_code != 200:
            raise OIDCError("token_exchange_failed")
        tok = _json_dict(r, "token_response_invalid")
        raw_id = tok.get("id_token")
        if not raw_id:
            raise OIDCError("id_token_missing")
        claims = await self._validate(raw_id, nonce=saved["nonce"])
        roles = extract_roles(claims, self.s.oidc_client_id)
        if tok.get("access_token"):  # los roles de cliente suelen venir en el access token
            try:
                roles |= extract_roles(await self._validate(tok["access_token"], nonce=None, access=True),
                                       self.s.oidc_client_id)
            except OIDCError as exc:
                log.warning("Access token OIDC descartado al extraer roles: %s", exc)
        return {
            "id_token": raw_id, "roles": roles, "sid": claims.get("sid"),
            "user": {"sub": claims["sub"], "username": claims.get("preferred_username") or claims["sub"],
                     "name": claims.get("name"), "email": claims.get("email")},
        }

    async def logout_url(self, id_token: str | None) -> str | None:
        """Prepara la URL para cerrar también la sesión única de Keycloak."""
        meta = await self.metadata()
        endpoint = meta.get("end_session_endpoint")
        if not endpoint:
            return None
        params = {"post_logout_redirect_uri": self.s.post_logout_uri, "client_id": self.s.oidc_client_id}
        if id_token:
            params["id_token_hint"] = id_token
        return endpoint + "?" + urlencode(params)

    async def validate_logout_token(self, raw: str):
        """Valida el logout_token que Keycloak envía por canal trasero."""
        claims = await self._decode(raw)  # firma contra el JWKS del emisor
        try:
            claims.validate(leeway=30)
        except JoseError:
            raise OIDCError("claims_invalid")
        if str(claims.get("iss", "")).rstrip("/") != self.issuer:
            raise OIDCError("claims_invalid")
        aud = claims.get("aud")
        auds = [aud] if isinstance(aud, str) else list(aud or [])
        if self.s.oidc_client_id not in auds:
            raise OIDCError("aud_invalid")
        if "nonce" in claims:  # un logout_token nunca lleva nonce
            raise OIDCError("nonce_present")
        if "http://schemas.openid.net/event/backchannel-logout" not in (claims.get("events") or {}):
            raise OIDCError("event_missing")
        if not (claims.get("sid") or claims.get("sub")):
            raise OIDCError("subject_missing")
        jti, iat = claims.get("jti"), claims.get("iat")
        now = time.time()
        try:
            iat_ts = float(iat)
        except (TypeError, ValueError):
            raise OIDCError("token_stale")
        if not isinstance(jti, str) or not jti or now - iat_ts > 600:  # obligatorio y reciente
            raise OIDCError("token_stale")
        # jti es un identificador único; recordarlo impide reutilizar el mismo token de cierre.
        if self._jti_store is not None:
            if not self._jti_store.record_jti(jti, now, ttl=900):
                raise OIDCError("replay")
        else:
            seen = self.__dict__.setdefault("_seen_jti", {})  # respaldo en memoria si no hay store
            for k in [k for k, t in seen.items() if now - t > 900]:
                del seen[k]
            if jti in seen:
                raise OIDCError("replay")
            seen[jti] = now
        return claims
