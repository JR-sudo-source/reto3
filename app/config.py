from urllib.parse import urlsplit

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Lee la configuración del entorno o de .env; los secretos no tienen valor por defecto."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_base_url: str
    cookie_secure: bool = True

    oidc_issuer: str
    oidc_client_id: str = "banca"
    oidc_client_secret: SecretStr
    role_consulta: str = "consulta"
    role_gestion: str = "gestion"

    mkd_base_url: str = "https://banco.passerlabs.com/api/v1"
    mkd_client_id: str
    mkd_client_secret: SecretStr
    mkd_webhook_secret: SecretStr | None = None  # reservado: esta versión no recibe webhooks

    ca_bundle: str | None = None  # CA de laboratorio SOLO para Keycloak (OIDC)
    mkd_ca_bundle: str | None = None  # normalmente vacío: MKD usa certificado público
    session_db: str = "data/sessions.sqlite3"
    audit_log: str = "logs/audit.log"
    session_idle_minutes: int = 15
    session_max_hours: int = 8
    http_timeout: float = 10.0
    dev_login_role: str = ""  # SOLO desarrollo local: entra sin Keycloak con ese rol. Vacío en producción

    @property
    def base_origin(self) -> str:
        """Devuelve solo esquema y dominio de la URL pública (por ejemplo, https://banca.ejemplo)."""
        u = urlsplit(self.app_base_url)
        return f"{u.scheme}://{u.netloc}"

    @property
    def idp_origin(self) -> str:
        """Devuelve el dominio de Keycloak para limitar desde dónde se permite iniciar sesión."""
        u = urlsplit(self.oidc_issuer)
        return f"{u.scheme}://{u.netloc}"

    @property
    def redirect_uri(self) -> str:
        """Dirección a la que Keycloak devuelve al usuario después del login."""
        return self.app_base_url.rstrip("/") + "/auth/callback"

    @property
    def post_logout_uri(self) -> str:
        """Página de esta aplicación que se muestra tras cerrar la sesión de Keycloak."""
        return self.app_base_url.rstrip("/") + "/logged-out"

    @property
    def session_cookie(self) -> str:
        """Usa el prefijo especial __Host- cuando HTTPS permite exigir una cookie segura."""
        # El prefijo __Host- obliga a Secure + Path=/ + sin Domain
        return "__Host-banca_sid" if self.cookie_secure else "banca_sid"
