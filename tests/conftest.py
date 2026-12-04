"""Datos y servicios falsos compartidos por las pruebas de la aplicación."""
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.mkd import schemas as sc
from app.security.session import SessionStore

# Identificadores fijos para distinguir la tarjeta virtual de la tarjeta principal de prueba.
CARD_ID = "11111111-1111-4111-8111-111111111111"
MAIN_ID = "22222222-2222-4222-8222-222222222222"
TRANSACTION_ID = "33333333-3333-4333-8333-333333333333"
ALERT_ID = "44444444-4444-4444-8444-444444444444"


class FakeMKD:
    """Simula respuestas de MKD y guarda las operaciones para comprobarlas en tests."""

    def __init__(self):
        self.cards, self.calls, self.error = [], [], None
        self.acknowledged_alerts = set()

    async def list_cards(self):
        if self.error:
            raise self.error
        return [sc.view_card(card) for card in self.cards]

    async def get_card(self, card_id):
        return sc.view_card(next(c for c in self.cards if c["id"] == card_id))

    async def get_group_identity(self):
        return sc.view_group_identity({"group_id": "group-1", "code": "demo", "name": "Grupo de prueba",
                                       "company_name": "Empresa de prueba",
                                       "scopes": ["cards:read", "cards:write"]})

    async def get_transaction(self, transaction_id):
        return sc.view_tx({
            "id": transaction_id, "card_id": CARD_ID, "amount": "25.00", "currency": "EUR",
            "merchant_name": "Comercio de prueba", "merchant_country": "ES", "mcc": "5411",
            "status": "AUTHORIZED", "risk_score": 5, "risk_level": "LOW", "risk_flags": [],
            "created_by": "grupo-demo", "created_at": "2026-12-03T08:00:00Z",
        })

    async def get_alert(self, alert_id):
        status = "ACKNOWLEDGED" if alert_id in self.acknowledged_alerts else "OPEN"
        return sc.view_alert({
            "id": alert_id, "type": "RISK", "severity": "HIGH", "status": status,
            "title": "Alerta de prueba", "description": "Revisa este movimiento.",
            "recommended_action": "Llamar al titular", "transaction_id": TRANSACTION_ID,
            "created_at": "2026-12-03T08:00:00Z",
        })

    async def revoke(self, card_id):
        self.calls.append(("revoke", card_id))
        return await self.get_card(card_id)

    async def unblock(self, card_id, reason):
        self.calls.append(("unblock", card_id, reason))
        return sc.view_alert({"status": "OPEN", "title": "Solicitud de desbloqueo"})

    async def block(self, card_id):
        self.calls.append(("block", card_id))
        return {}

    async def create_virtual(self, payload):
        self.calls.append(("create", payload))
        return sc.view_card({"id": "55555555-5555-4555-8555-555555555555", "type": "VIRTUAL",
                             "status": "ACTIVE", "is_single_use": payload["usage_type"] == "SINGLE_USE"})

    async def authorize_transaction(self, card_id, payload):
        self.calls.append(("authorize", card_id, payload))
        return sc.view_tx({
            "id": TRANSACTION_ID, "card_id": card_id, "amount": payload["amount"], "currency": "EUR",
            "merchant_name": payload["merchant_name"], "merchant_country": payload["merchant_country"],
            "mcc": payload["mcc"], "status": "AUTHORIZED", "risk_score": 5, "risk_level": "LOW",
            "risk_flags": [], "created_by": "grupo-demo", "created_at": "2026-12-03T08:00:00Z",
        })

    async def acknowledge_alert(self, alert_id):
        self.calls.append(("acknowledge_alert", alert_id))
        self.acknowledged_alerts.add(alert_id)
        return await self.get_alert(alert_id)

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
