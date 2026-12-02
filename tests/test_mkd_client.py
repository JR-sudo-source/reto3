"""Pruebas del cliente de MKD: respuestas, errores y datos que se muestran."""
import asyncio

import httpx
import pytest
import respx

from app.mkd.client import MKDClient, MKDRejected, MKDUnavailable
from app.mkd import schemas as sc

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


def test_enmascarado_y_datos_ausentes():
    """Se muestran solo los últimos cuatro dígitos y no se inventan datos ausentes."""
    assert sc.mask_card({"number": "4111 1111 1111 1234"}) == "•••• 1234"
    assert sc.mask_card({}) is None
    assert sc.view_tx({})["amount"] is None  # no se inventan valores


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
    assert v["masked"] == "•••• 2090" and v["usage"] == "SINGLE_USE" and v["limit"] == "100.50"
    assert v["available"] == "95.50" and v["id"] == "abc"
    main = sc.view_card({"id": "x", "type": "MAIN", "is_single_use": False})
    assert main["usage_label"] == "No aplica"
    ok, _ = sc.validate_virtual({"usage_type": "SINGLE_USE", "limit": "10", "allowed_mcc": "5411"})
    assert sc.build_virtual_payload(ok)["allowed_mcc"] == "5411"
