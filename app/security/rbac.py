"""Autenticación/autorización en servidor. Deniega por defecto."""
import hmac
import secrets
from urllib.parse import urlsplit

from fastapi import Request

from .. import audit
from .session import Sess


class NeedLogin(Exception):
    """Señala que una ruta requiere una sesión autenticada."""

    pass


class Forbidden(Exception):
    """Señala que la sesión existe, pero no tiene permiso para esta acción."""

    pass


def get_sess(request: Request) -> Sess | None:
    """Busca la sesión guardada en el servidor usando el identificador de la cookie."""
    s = request.app.state.settings
    return request.app.state.store.get(request.cookies.get(s.session_cookie))


def username(sess: Sess | None) -> str | None:
    """Obtiene el nombre de usuario para escribirlo en la auditoría."""
    return (sess.data.get("user") or {}).get("username") if sess else None


def require(*role_settings: str):
    """Crea un control de acceso que exige una sesión y al menos uno de los roles indicados."""
    async def dependency(request: Request) -> Sess:
        s = request.app.state.settings
        sess = get_sess(request)
        action = f"{request.method} {request.url.path}"
        if sess is None or "user" not in sess.data:
            audit.event("access_denied", None, action, "no_session")
            raise NeedLogin()
        # Los nombres se resuelven desde la configuración para permitir cambiar roles sin tocar rutas.
        allowed = {getattr(s, name) for name in role_settings}
        if not allowed & set(sess.data.get("roles", [])):
            audit.event("access_denied", username(sess), action, "role_missing")
            raise Forbidden()
        return sess

    return dependency


view_access = require("role_consulta", "role_gestion")  # consulta y gestión pueden ver
manage_access = require("role_gestion")  # solo gestión puede operar

PERM_VIEW = ("cards:read", "transactions:read", "alerts:read")
PERM_MANAGE = PERM_VIEW + (
    "cards:create_virtual", "cards:revoke", "cards:unblock", "cards:authorize", "alerts:acknowledge"
)


def user_permissions(settings, roles: list[str] | set[str]) -> set[str]:
    """Calcula permisos efectivos únicamente a partir de los roles asignados al cliente banca."""
    role_set = set(roles)
    perms: set[str] = set()
    if settings.role_consulta in role_set:
        perms.update(PERM_VIEW)
    if settings.role_gestion in role_set:
        perms.update(PERM_MANAGE)
    return perms


def role_label(settings, roles: list[str] | set[str]) -> str:
    """Devuelve el nombre legible del nivel de acceso que verá la persona."""
    role_set = set(roles)
    if settings.role_gestion in role_set:
        return "Gestión"
    if settings.role_consulta in role_set:
        return "Consulta"
    return "Sin acceso"


def check_csrf(request: Request, sess: Sess, token: str) -> None:
    """Rechaza formularios falsos comprobando token y, si existe, el sitio de origen."""
    s = request.app.state.settings
    expected = sess.data.get("csrf", "")
    ok = bool(token) and hmac.compare_digest(token.encode(), expected.encode())
    origin = request.headers.get("origin")
    if origin:
        # Origin identifica el sitio que envió el formulario y debe ser el de esta aplicación.
        if origin != s.base_origin:
            ok = False
    else:
        # Algunos navegadores envían Referer en lugar de Origin; se valida como alternativa.
        referer = request.headers.get("referer")
        if referer:
            r_url = urlsplit(referer)
            if f"{r_url.scheme}://{r_url.netloc}" != s.base_origin:
                ok = False
    if not ok:
        audit.event("access_denied", username(sess), f"{request.method} {request.url.path}", "csrf")
        raise Forbidden()


def issue_nonce(sess: Sess, key: str) -> str:
    """Genera un nonce de un solo uso ligado a la sesión para evitar envíos duplicados."""
    nonces = sess.data.setdefault("nonces", {})
    nonce = secrets.token_urlsafe(24)
    nonces[key] = nonce
    sess.save()
    return nonce


def consume_nonce(sess: Sess, key: str, nonce: str) -> bool:
    """Si el formulario envía idem_nonce, exige que sea válido y lo consume atómicamente."""
    if not nonce:
        return True
    ok = sess.store.consume_nonce(sess.sid, key, nonce)
    if ok and isinstance(sess.data.get("nonces"), dict):
        sess.data["nonces"].pop(key, None)
    return ok
