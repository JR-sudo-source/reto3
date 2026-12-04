"""Pruebas del cliente de MKD: respuestas, errores y datos que se muestran."""
import asyncio

import httpx
import pytest
import respx

from app.mkd.client import MKDClient, MKDRejected, MKDUnavailable
from app.mkd import schemas as sc
from app.mkd.models import Alert, Card, GroupIdentity, Transaction

BASE = "https://banco.test/api/v1"


def run(coro):
    """Ejecuta una operación asíncrona dentro de una prueba normal."""
    return asyncio.run(coro)


def test_lista_vacia(settings):
    """Una respuesta válida sin tarjetas se interpreta como una lista vacía."""
    async def go():
        c = MKDClient(settings)
        with respx.mock(base_url=BASE) as m:
            m.post("/auth/token").respond(200, json={"access_token": "t", "expires_in": 300})
            m.get("/cards").respond(200, json=[])
            return await c.list_cards()
    assert run(go()) == []


def test_409_es_rechazo_comprensible(settings):
    """El detalle privado que envía MKD no se filtra en el mensaje mostrado."""
    async def go():
        c = MKDClient(settings)
        with respx.mock(base_url=BASE) as m:
            m.post("/auth/token").respond(200, json={"access_token": "t"})
            m.post("/cards/abc/revoke").respond(409, json={"detail": "secreto interno"})
            await c.revoke("abc")
    with pytest.raises(MKDRejected) as e:
        run(go())
    assert "secreto interno" not in e.value.user_message


def test_sin_conexion(settings):
    """Un fallo de red se convierte en un error de servicio no disponible."""
    async def go():
        c = MKDClient(settings)
        with respx.mock(base_url=BASE) as m:
            m.post("/auth/token").mock(side_effect=httpx.ConnectError("x"))
            await c.list_cards()
    with pytest.raises(MKDUnavailable):
        run(go())


def test_token_caducado_se_renueva_una_vez(settings):
    """Ante un 401 se pide un token nuevo y se repite la consulta una sola vez."""
    async def go():
        c = MKDClient(settings)
        with respx.mock(base_url=BASE) as m:
            tok = m.post("/auth/token").respond(200, json={"access_token": "t", "expires_in": 300})
            m.get("/cards").mock(side_effect=[httpx.Response(401), httpx.Response(200, json=[])])
            await c.list_cards()
            return tok.call_count
    assert run(go()) == 2


def test_cliente_llama_a_todas_las_operaciones_publicas(settings):
    """El cliente autentica una vez y cubre cada operación del contrato público MKD."""
    async def go():
        c = MKDClient(settings)
        with respx.mock(base_url=BASE) as m:
            token = m.post("/auth/token").respond(200, json={"access_token": "t", "expires_in": 300})
            me = m.get("/auth/me").respond(200, json={"group_id": "g", "scopes": ["cards:read"]})
            cards = m.get("/cards").respond(200, json=[])
            card = m.get("/cards/card-1").respond(200, json={"id": "card-1"})
            create = m.post("/cards/virtual").respond(201, json={"id": "new-card"})
            auth = m.post("/cards/card-1/authorize").respond(201, json={"id": "tx-2"})
            revoke = m.post("/cards/card-1/revoke").respond(200, json={"id": "card-1"})
            unblock = m.post("/cards/card-main/unblock-requests").respond(201, json={"id": "alert-2"})
            transactions = m.get("/transactions").respond(200, json=[])
            tx = m.get("/transactions/tx-1").respond(200, json={"id": "tx-1"})
            alerts = m.get("/alerts").respond(200, json=[])
            alert = m.get("/alerts/alert-1").respond(200, json={"id": "alert-1"})
            ack = m.post("/alerts/alert-1/acknowledge").respond(200, json={"status": "ACKNOWLEDGED"})
            identity = await c.get_group_identity()
            card_rows = await c.list_cards()
            card_details = await c.get_card("card-1")
            new_card = await c.create_virtual({"usage_type": "PERMANENT", "limit": "10"})
            authorized = await c.authorize_transaction("card-1", {"amount": "5.00"})
            revoked = await c.revoke("card-1")
            unblock_alert = await c.unblock("card-main", "Motivo")
            transaction_rows = await c.list_transactions(limit=25, offset=0)
            transaction = await c.get_transaction("tx-1")
            alert_rows = await c.list_alerts(limit=25, offset=0)
            details = await c.get_alert("alert-1")
            acknowledged = await c.acknowledge_alert("alert-1")
            return (identity, card_rows, card_details, new_card, authorized, revoked, unblock_alert,
                    transaction_rows, transaction, alert_rows, details, acknowledged,
                    token, (me, cards, card, create, auth, revoke, unblock, transactions, tx, alerts, alert, ack))

    (identity, card_rows, card_details, new_card, authorized, revoked, unblock_alert, transaction_rows,
     transaction, alert_rows, details, acknowledged, token, routes) = run(go())

    assert isinstance(identity, GroupIdentity) and identity.group_id == "g"
    assert card_rows == [] and isinstance(card_details, Card) and card_details.id == "card-1"
    assert isinstance(new_card, Card) and new_card.id == "new-card"
    assert isinstance(revoked, Card) and isinstance(authorized, Transaction)
    assert isinstance(unblock_alert, Alert)
    assert transaction_rows == [] and isinstance(transaction, Transaction) and transaction.id == "tx-1"
    assert alert_rows == [] and isinstance(details, Alert) and details.id == "alert-1"
    assert isinstance(acknowledged, Alert) and acknowledged.status == "ACKNOWLEDGED"
    assert token.called and all(route.called for route in routes)


def test_enmascarado_y_datos_ausentes():
    """Se muestran solo los últimos cuatro dígitos y no se inventan datos ausentes."""
    assert sc.mask_card({"number": "4111 1111 1111 1234"}) == "•••• 1234"
    assert sc.mask_card({}) is None
    assert sc.view_tx({}).amount is None  # no se inventan valores


def test_validacion_tarjeta_virtual():
    """Los ejemplos aceptados y rechazados respetan límites de negocio del formulario."""
    ok, err = sc.validate_virtual({"usage_type": "SINGLE_USE", "limit": "5000", "expires_in_days": "90"})
    assert ok and not err
    for bad in ({"usage_type": "SINGLE_USE", "limit": "0"}, {"usage_type": "SINGLE_USE", "limit": "5001"},
                {"usage_type": "SINGLE_USE", "limit": "10", "expires_in_days": "91"},
                {"usage_type": "X", "limit": "10"}, {"usage_type": "PERMANENT", "limit": "10", "allowed_mcc": "54a1"},
                {"usage_type": "PERMANENT", "limit": "10", "merchant_restriction": "x" * 121}):
        assert sc.validate_virtual(bad)[0] is None


def test_tarjeta_con_formato_real_de_la_api():
    """Los nombres reales de MKD se traducen al formato usado por la interfaz."""
    v = sc.view_card({"id": "ABC", "type": "VIRTUAL", "status": "USED", "masked_pan": "**** **** **** 2090",
                      "credit_limit": "100.50", "available_limit": "95.50", "is_single_use": True})
    assert v.masked == "•••• 2090" and v.usage == "SINGLE_USE" and v.limit == "100.50"
    assert v.available == "95.50" and v.id == "abc"
    main = sc.view_card({"id": "x", "type": "MAIN", "is_single_use": False})
    assert main.usage_label == "No aplica"
    assert not v.can_revoke and not v.can_authorize and not main.can_request_unblock
    blocked = sc.view_card({"id": "y", "type": "MAIN", "status": "BLOCKED"})
    assert blocked.can_request_unblock
    ok, _ = sc.validate_virtual({"usage_type": "SINGLE_USE", "limit": "10", "allowed_mcc": "5411"})
    assert sc.build_virtual_payload(ok)["allowed_mcc"] == "5411"


def test_objeto_alerta_indica_si_se_puede_confirmar():
    """La regla de confirmación queda encapsulada en el objeto y no duplicada en la vista."""
    opened = sc.view_alert({"id": "a1", "status": "OPEN"})
    acknowledged = sc.view_alert({"id": "a2", "status": "ACKNOWLEDGED"})

    assert opened.can_acknowledge
    assert not acknowledged.can_acknowledge


def test_validacion_datos_de_autorizacion():
    """La simulación aplica los límites publicados por el esquema OpenAPI."""
    clean, errors = sc.validate_authorization({
        "amount": "25,50", "merchant_name": "Tienda", "merchant_country": "es", "mcc": "5411",
    })
    assert clean == {"amount": "25.50", "merchant_name": "Tienda", "merchant_country": "ES", "mcc": "5411"}
    assert errors == []
    for bad in (
        {"amount": "0", "merchant_name": "Tienda", "mcc": "5411"},
        {"amount": "5000.01", "merchant_name": "Tienda", "mcc": "5411"},
        {"amount": "5", "merchant_name": "A", "mcc": "5411"},
        {"amount": "5", "merchant_name": "Tienda", "merchant_country": "ESP", "mcc": "5411"},
        {"amount": "5", "merchant_name": "Tienda", "mcc": "54a1"},
    ):
        assert sc.validate_authorization(bad)[0] is None
