"""Datos y servicios falsos compartidos por las pruebas de la aplicación."""
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.security.session import SessionStore

# Identificadores fijos para distinguir la tarjeta virtual de la tarjeta principal de prueba.
CARD_ID = "11111111-1111-4111-8111-111111111111"
MAIN_ID = "22222222-2222-4222-8222-222222222222"


class FakeMKD:
    """Simula respuestas de MKD y guarda las operaciones para comprobarlas en tests."""

    def __init__(self):
        self.cards, self.calls, self.error = [], [], None

    async def list_cards(self):
        if self.error:
            raise self.error
        return self.cards

    async def get_card(self, card_id):
        return next(c for c in self.cards if c["id"] == card_id)

    async def revoke(self, card_id):
        self.calls.append(("revoke", card_id))
        return {}

    async def unblock(self, card_id, reason):
        self.calls.append(("unblock", card_id, reason))
        return {}

    async def block(self, card_id):
        self.calls.append(("block", card_id))
        return {}

    async def create_virtual(self, payload):
        self.calls.append(("create", payload))
        return {}

    async def list_transactions(self, **kw):
        return []

    async def list_alerts(self, **kw):
        return []

    async def aclose(self):
        pass


@pytest.fixture
def settings(tmp_path):
    """Usa credenciales ficticias y una base temporal para no tocar datos reales."""
    return Settings(_env_file=None, app_base_url="https://banca.test", cookie_secure=False,
                    oidc_issuer="https://auth.test/realms/dee", oidc_client_secret="x",
                    mkd_client_id="cid", mkd_client_secret="csecret", mkd_base_url="https://banco.test/api/v1",
                    session_db=str(tmp_path / "s.sqlite3"), audit_log=str(tmp_path / "audit.log"))


@pytest.fixture
def env(settings):
    """Monta la aplicación con tarjetas de ejemplo y un MKD falso."""
    store = SessionStore(settings.session_db, 15, 8)
    fake = FakeMKD()
    fake.cards = [
        {"id": MAIN_ID, "type": "MAIN", "status": "ACTIVE", "number": "4111111111111111"},
        {"id": CARD_ID, "type": "VIRTUAL", "status": "ACTIVE", "usage_type": "PERMANENT"},
    ]
    app = create_app(settings, mkd=fake, store=store)
    return app, store, fake, settings


def login(env, role):
    """Crea una sesión de prueba con el rol indicado, sin llamar a Keycloak."""
    app, store, fake, settings = env
    sess = store.create({"user": {"username": "ana", "sub": "1", "name": "Ana"}, "roles": [role],
                          "id_token": "tok"})
    client = TestClient(app, follow_redirects=False)
    client.cookies.set(settings.session_cookie, sess.sid)
    return client, sess.data["csrf"]
