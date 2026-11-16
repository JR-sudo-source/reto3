from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    """Todo se carga del entorno. Sin valores por defecto para secretos."""
    oidc_issuer: str
    oidc_client_id: str
    oidc_client_secret: str
    session_secret: str
    mkd_base_url: str
    mkd_client_id: str
    mkd_client_secret: str
    mkd_webhook_secret: str
