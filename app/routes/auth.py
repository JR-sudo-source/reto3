"""Rutas de inicio de sesión, callback de Keycloak y cierre de sesión."""
import hmac

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from .. import audit
from ..security.rbac import check_csrf, get_sess, view_access
from ..web import error_page, render

router = APIRouter()


def _set_cookie(request: Request, resp, sid: str) -> None:
    """Entrega al navegador solo el ID de sesión, no los tokens de autenticación."""
    s = request.app.state.settings
    resp.set_cookie(s.session_cookie, sid, httponly=True, secure=s.cookie_secure, samesite="lax", path="/")


@router.get("/")
async def index(request: Request):
    """Envía a la persona a tarjetas si ya inició sesión; si no, empieza el login."""
    sess = get_sess(request)
    return RedirectResponse("/cards" if sess and "user" in sess.data else "/auth/login", 303)


@router.get("/auth/login")
async def login(request: Request, switch: bool = False):
    """Inicia Keycloak o crea una sesión local solo cuando el modo de desarrollo está habilitado."""
    s = request.app.state.settings
    if s.dev_login_role:  # solo desarrollo local (validado al arrancar)
        dev = request.app.state.store.create({
            "user": {"sub": "dev", "username": "dev-local", "name": "Usuario local (desarrollo)", "email": None},
            "roles": [s.dev_login_role]})
        audit.event("login", "dev-local", "dev_login", "ok", roles=[s.dev_login_role], sub="dev")
        resp = RedirectResponse("/cards", 303)
        _set_cookie(request, resp, dev.sid)
        return resp
    url, saved = await request.app.state.oidc.start(prompt="login" if switch else None)
    pre = request.app.state.store.create({"oidc": saved})  # sesión previa solo con state/nonce/PKCE
    resp = RedirectResponse(url, 303)
    _set_cookie(request, resp, pre.sid)
    return resp


@router.get("/auth/callback")
async def callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None):
    """Recibe el regreso de Keycloak, valida la respuesta y crea una sesión nueva."""
    app = request.app.state
    s = app.settings
    pre = get_sess(request)
    saved = (pre.data.get("oidc") if pre else None)
    if pre:
        app.store.delete(pre.sid)  # state de un solo uso
    # State relaciona este regreso con el login que se inició en este mismo navegador.
    saved_state = (saved or {}).get("state") if isinstance(saved, dict) else None
    if error or not code or not state or not saved_state or not hmac.compare_digest(state.encode(), saved_state.encode()):
        audit.event("login", None, "oidc_callback", "invalid_state_or_error")
        return error_page(request, 400, "No se pudo iniciar sesión", "El inicio de sesión no es válido o ha caducado.",
                          login=True)
    result = await app.oidc.finish(code, saved)
    # Se ignoran roles ajenos a la banca; LDAP y WordPress no conceden permisos aquí.
    roles = sorted(result["roles"] & {s.role_consulta, s.role_gestion})
    username = result["user"]["username"]
    if not roles:
        audit.event("access_denied", username, "login", "no_valid_role", sub=result["user"]["sub"])
        return error_page(
            request, 403, "Sin acceso",
            f"La identidad «{username}» es válida, pero no tienes ningún rol asignado para Banca DEE "
            "(consulta o gestión). Solicítalo al administrador de identidades.",
            switch_user=True,
        )
    new = app.store.create({"user": result["user"], "roles": roles, "id_token": result["id_token"],
                             "kc_sid": result.get("sid")})  # nuevo sid
    audit.event("login", username, "oidc_callback", "ok", roles=roles, sub=result["user"]["sub"])
    resp = RedirectResponse("/cards", 303)
    _set_cookie(request, resp, new.sid)
    return resp


@router.post("/auth/logout")
async def logout(request: Request, csrf_token: str = Form(""), sess=Depends(view_access)):
    """Cierra primero la sesión local y después solicita a Keycloak cerrar el SSO."""
    check_csrf(request, sess, csrf_token)
    app = request.app.state
    id_token, username = sess.data.get("id_token"), sess.data["user"]["username"]
    app.store.delete(sess.sid)
    audit.event("logout", username, "logout", "ok")
    try:
        target = "/logged-out" if app.settings.dev_login_role else (await app.oidc.logout_url(id_token) or "/logged-out")
    except Exception:
        # La sesión local ya se borró: Keycloak no debe impedir que la persona salga de la banca.
        target = "/logged-out"  # sesión local ya destruida aunque Keycloak no responda
    resp = RedirectResponse(target, 303)
    s = app.settings
    resp.delete_cookie(s.session_cookie, path="/", secure=s.cookie_secure, httponly=True, samesite="lax")
    return resp


@router.post("/auth/backchannel-logout")
async def backchannel_logout(request: Request, logout_token: str = Form("")):
    """Llamada servidor a servidor de Keycloak al cerrar sesión en otra aplicación (sin cookie ni CSRF:
    la autenticidad se garantiza validando la firma y los claims del logout_token)."""
    app = request.app.state
    try:
        claims = await app.oidc.validate_logout_token(logout_token)
    except Exception:
        audit.event("access_denied", None, "POST /auth/backchannel-logout", "bad_logout_token")
        return Response(status_code=400, headers={"Cache-Control": "no-store"})
    n = app.store.delete_by_kc(claims.get("sid"), claims.get("sub"))
    audit.event("logout", claims.get("sub"), "backchannel_logout", "ok", sessions=n)
    return Response(status_code=200, headers={"Cache-Control": "no-store"})


@router.get("/logged-out")
async def logged_out(request: Request):
    """Muestra la confirmación de cierre de sesión."""
    return render(request, "page.html", None, title="Sesión cerrada",
                  message="Has cerrado sesión en la aplicación bancaria.", login=True)


@router.get("/health")
async def health(request: Request):
    """Permite al supervisor comprobar que la aplicación y su base de sesiones responden."""
    try:
        request.app.state.store.ping()
    except Exception:
        return JSONResponse({"status": "error"}, status_code=503)
    return {"status": "ok"}
