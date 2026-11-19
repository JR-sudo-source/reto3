"""Autenticación/autorización en servidor. Deniega por defecto."""
import hmac

from fastapi import Request

from .. import audit
from .session import Sess


class NeedLogin(Exception):
    pass


class Forbidden(Exception):
    pass


def get_sess(request: Request) -> Sess | None:
    s = request.app.state.settings
    return request.app.state.store.get(request.cookies.get(s.session_cookie))


def username(sess: Sess | None) -> str | None:
    return (sess.data.get("user") or {}).get("username") if sess else None


def require(*role_settings: str):
    async def dependency(request: Request) -> Sess:
        s = request.app.state.settings
        sess = get_sess(request)
        action = f"{request.method} {request.url.path}"
        if sess is None or "user" not in sess.data:
            audit.event("access_denied", None, action, "no_session")
            raise NeedLogin()
        allowed = {getattr(s, name) for name in role_settings}
        if not allowed & set(sess.data.get("roles", [])):
            audit.event("access_denied", username(sess), action, "role_missing")
            raise Forbidden()
        return sess

    return dependency


view_access = require("role_consulta", "role_gestion")  # consulta y gestión pueden ver
manage_access = require("role_gestion")  # solo gestión puede operar


def check_csrf(request: Request, sess: Sess, token: str) -> None:
    s = request.app.state.settings
    expected = sess.data.get("csrf", "")
    ok = bool(token) and hmac.compare_digest(token.encode(), expected.encode())
    origin = request.headers.get("origin")
    if origin and origin != s.base_origin:
        ok = False
    if not ok:
        audit.event("access_denied", username(sess), f"{request.method} {request.url.path}", "csrf")
        raise Forbidden()
