"""Arranque de Banca DEE: conecta las rutas web con autenticación, sesiones y MKD."""
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import audit
from .config import Settings
from .mkd.client import MKDAuthError, MKDClient, MKDError, MKDUnavailable
from .routes import auth, views
from .security.oidc import OIDCClient, OIDCError
from .security.rbac import Forbidden, NeedLogin
from .security.session import SessionStore
from .web import error_page

log = logging.getLogger("app")


def create_app(settings: Settings | None = None, mkd=None, store=None, oidc=None) -> FastAPI:
    """Construye la aplicación y conecta configuración, servicios externos y rutas.

    Los parámetros opcionales permiten sustituir los servicios reales por versiones de prueba.
    """
    settings = settings or Settings()
    audit.setup(settings.audit_log)
    if settings.dev_login_role:  # el modo desarrollo solo se permite en localhost y con un rol válido
        try:
            base_url = urlsplit(settings.app_base_url)
            local = (
                base_url.scheme in {"http", "https"}
                and base_url.hostname in {"localhost", "127.0.0.1", "::1"}
            )
        except ValueError:
            base_url = None
            local = False
        if (
            not local
            or settings.dev_login_role not in (settings.role_consulta, settings.role_gestion)
            or (base_url is not None and base_url.scheme == "http" and settings.cookie_secure)
        ):
            raise RuntimeError(
                "DEV_LOGIN_ROLE solo se admite en localhost/loopback, con cookies compatibles y un rol válido"
            )
        log.warning("MODO DESARROLLO ACTIVO: inicio de sesión sin Keycloak")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        """Limpia sesiones caducadas al arrancar y cierra conexiones al apagar."""
        app.state.store.purge()
        yield
        await app.state.mkd.aclose()
        await app.state.oidc.aclose()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)  # sin /docs ni /openapi.json
    app.state.settings = settings
    app.state.store = store or SessionStore(settings.session_db, settings.session_idle_minutes,
                                            settings.session_max_hours)
    app.state.mkd = mkd or MKDClient(settings)
    app.state.oidc = oidc or OIDCClient(settings, jti_store=app.state.store)
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    app.include_router(auth.router)
    app.include_router(views.router)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        """Añade cabeceras que limitan contenido, caché y uso dentro de otros sitios."""
        resp = await call_next(request)
        h = resp.headers
        h["Content-Security-Policy"] = ("default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; "
                                       f"frame-ancestors 'none'; form-action 'self' {settings.idp_origin}")
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "same-origin"
        h["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        if not request.url.path.startswith("/static"):
            h["Cache-Control"] = "no-store"
        if settings.cookie_secure:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    # Cada manejador convierte un error técnico en una respuesta apropiada para el usuario.
    # No se envían detalles internos del servidor a la página.
    # Sin sesión se pide entrar; con sesión pero sin permiso se responde con acceso denegado.
    @app.exception_handler(NeedLogin)
    async def _need_login(request, exc):
        return error_page(request, 401, "Sesión no iniciada o caducada",
                          "Inicia sesión con tu identidad corporativa para continuar.", login=True)

    @app.exception_handler(Forbidden)
    async def _forbidden(request, exc):
        return error_page(request, 403, "Acción no permitida", "Tu perfil no permite realizar esta acción.")

    # Los fallos de servicios externos se separan de los errores internos de la aplicación.
    @app.exception_handler(MKDUnavailable)
    async def _unavailable(request, exc):
        return error_page(request, 503, "MKD Fintech no responde",
                          "No se puede conectar con MKD Fintech. No se ha modificado nada.", retry=True)

    @app.exception_handler(MKDAuthError)
    async def _mkd_auth(request, exc):
        return error_page(request, 502, "Error de integración", exc.user_message)

    @app.exception_handler(MKDError)
    async def _mkd_error(request, exc):
        return error_page(request, 502, "Error al consultar MKD Fintech", exc.user_message, retry=True)

    @app.exception_handler(OIDCError)
    async def _oidc(request, exc):
        log.warning("OIDC rechazado: %s", exc)
        return error_page(request, 400, "No se pudo iniciar sesión",
                          "No se ha podido validar la respuesta de autenticación. Inténtalo de nuevo.", login=True)

    @app.exception_handler(httpx.HTTPError)
    async def _idp_down(request, exc):
        return error_page(request, 503, "Servicio de identidad no disponible",
                          "No se puede contactar con el sistema de identidad corporativa.", retry=True)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request, exc):
        titles = {404: "No encontrado", 405: "Método no permitido"}
        return error_page(request, exc.status_code, titles.get(exc.status_code, "Error"),
                          "El recurso solicitado no está disponible.")

    @app.exception_handler(RequestValidationError)
    async def _invalid(request, exc):
        return error_page(request, 400, "Petición no válida", "Los datos enviados no son válidos.")

    @app.exception_handler(Exception)
    async def _unexpected(request, exc):
        log.exception("Error no controlado en %s", request.url.path)  # traza solo en el log del servidor
        return error_page(request, 500, "Error inesperado", "Se ha producido un error. Inténtalo de nuevo más tarde.")

    return app


def app_factory() -> FastAPI:  # uvicorn app.main:app_factory --factory
    """Punto de entrada que Uvicorn usa para crear la aplicación en producción."""
    return create_app()
