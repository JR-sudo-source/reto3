from fastapi import FastAPI

app = FastAPI(title="Banca MKD Fintech", docs_url=None, redoc_url=None)
# TODO: sesión (cookies Secure/HttpOnly/SameSite), CSRF, cabeceras de seguridad,
# routers: auth (OIDC+PKCE), cards, transactions, alerts, y manejador global de errores sin trazas.
