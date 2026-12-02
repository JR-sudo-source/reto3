from datetime import datetime
from pathlib import Path

from fastapi import Request
from fastapi.templating import Jinja2Templates

from .security.rbac import get_sess, role_label, user_permissions

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))  # autoescape activado


def now_str() -> str:
    """Crea la hora local legible que se muestra sobre las tablas de datos."""
    return datetime.now().astimezone().strftime("%d/%m/%Y %H:%M:%S %Z")


def flash(sess, kind: str, message: str) -> None:
    """Guarda un aviso para mostrarlo una sola vez en la siguiente página."""
    sess.data["flash"] = {"kind": kind, "text": message}
    sess.save()


def render(request: Request, name: str, sess=None, status: int = 200, active: str | None = None, **ctx):
    """Combina los datos comunes (usuario, permisos y CSRF) con los datos propios de la página."""
    s = request.app.state.settings
    base = {
        "dev": bool(s.dev_login_role), "user": None, "roles": [], "role_name": "Sin acceso",
        "perms": set(), "can_manage": False, "csrf": "", "flash": None, "active": active,
    }
    if sess is not None:
        d = sess.data
        roles = list(d.get("roles", []))
        base.update(
            user=d.get("user"),
            roles=roles,
            role_name=role_label(s, roles),
            perms=user_permissions(s, roles),
            can_manage=s.role_gestion in roles,
            csrf=d.get("csrf", ""),
        )
        pending = d.pop("flash", None)
        if pending:
            sess.save()
            base["flash"] = pending
    base.update(ctx)
    return templates.TemplateResponse(request, name, base, status_code=status)


def error_page(request: Request, status: int, title: str, message: str, *, retry: bool = False,
               login: bool = False, switch_user: bool = False):
    """Muestra un error comprensible sin exponer trazas ni detalles internos del servidor."""
    retry_url = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    return render(request, "page.html", get_sess(request), status=status, title=title, message=message,
                  retry=retry and request.method == "GET", retry_url=retry_url,
                  login=login, switch_user=switch_user)
