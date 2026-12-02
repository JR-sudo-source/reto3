import re

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from .conftest import CARD_ID, MAIN_ID, login


def test_sin_sesion_no_accede_a_datos(env):
    client = TestClient(env[0], follow_redirects=False)
    r = client.get("/cards")
    assert r.status_code == 401 and "4111" not in r.text
    assert client.post(f"/cards/{CARD_ID}/revoke").status_code == 401


def test_consulta_puede_ver_y_numero_enmascarado(env):
    client, _ = login(env, "consulta")
    r = client.get("/cards")
    assert r.status_code == 200 and "•••• 1111" in r.text
    assert "4111111111111111" not in r.text
    assert "Crear tarjeta virtual" not in r.text  # no se ofrecen acciones de gestión


def test_consulta_no_puede_operar_por_peticion_directa(env):
    client, csrf = login(env, "consulta")
    for path in (f"/cards/{CARD_ID}/revoke", "/virtual-cards/create", "/virtual-cards/review"):
        r = client.post(path, data={"csrf_token": csrf, "usage_type": "PERMANENT", "limit": "10"})
        assert r.status_code == 403
    assert client.get(f"/cards/{CARD_ID}/revoke").status_code == 403
    assert env[2].calls == []


def test_gestion_sin_csrf_es_rechazado(env):
    client, _ = login(env, "gestion")
    assert client.post(f"/cards/{CARD_ID}/revoke", data={}).status_code == 403
    assert client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": "falso"}).status_code == 403
    assert env[2].calls == []


def test_gestion_revoca_con_confirmacion_previa(env):
    client, csrf = login(env, "gestion")
    page = client.get(f"/cards/{CARD_ID}/revoke")
    assert page.status_code == 200 and CARD_ID in page.text  # identifica la tarjeta
    r = client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": csrf})
    assert r.status_code == 303 and env[2].calls == [("revoke", CARD_ID)]


def test_tarjeta_ajena_al_grupo_da_404(env):
    client, csrf = login(env, "gestion")
    other = "33333333-3333-4333-8333-333333333333"
    assert client.post(f"/cards/{other}/revoke", data={"csrf_token": csrf}).status_code == 404
    assert client.post("/cards/no-es-uuid/revoke", data={"csrf_token": csrf}).status_code == 404
    assert env[2].calls == []


def test_rol_desconocido_se_deniega_por_defecto(env):
    client, _ = login(env, "admin")
    assert client.get("/cards").status_code == 403


def test_permisos_bancarios_corresponden_a_roles_keycloak(env):
    from app.security.rbac import user_permissions

    settings = env[3]
    consulta = user_permissions(settings, ["consulta"])
    gestion = user_permissions(settings, ["gestion"])
    assert consulta == {"cards:read", "transactions:read", "alerts:read"}
    assert gestion == consulta | {"cards:create_virtual", "cards:revoke", "cards:unblock"}


def test_gestion_no_puede_bloquear_tarjetas(env):
    client, csrf = login(env, "gestion")
    page = client.get("/cards")
    assert "Bloquear" not in page.text
    assert client.get(f"/cards/{MAIN_ID}/block").status_code == 404
    assert client.post(f"/cards/{MAIN_ID}/block", data={"csrf_token": csrf}).status_code == 404
    assert env[2].calls == []


def test_lista_vacia_y_fallo_de_conexion(env):
    from app.mkd.client import MKDUnavailable
    client, _ = login(env, "consulta")
    env[2].cards = []
    assert "ninguna tarjeta" in client.get("/cards").text
    env[2].error = MKDUnavailable("x")
    r = client.get("/cards")
    assert r.status_code == 503 and "Reintentar" in r.text


def test_operacion_rechazada_no_se_presenta_como_exito(env):
    from app.mkd.client import MKDRejected
    client, csrf = login(env, "gestion")

    async def boom(card_id):
        raise MKDRejected("El banco ha rechazado la operación.", 409)
    env[2].revoke = boom
    client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": csrf})
    page = client.get("/cards")
    assert "No se ha realizado la operación" in page.text and "Tarjeta revocada" not in page.text


def test_logout_requiere_post_con_csrf(env):
    client, csrf = login(env, "consulta")
    assert client.get("/auth/logout").status_code == 405
    assert client.post("/auth/logout", data={}).status_code == 403


def test_login_local_usa_rol_configurado_sin_keycloak(env):
    _, store, mkd, settings = env
    settings = settings.model_copy(update={
        "app_base_url": "http://localhost:8000", "cookie_secure": False, "dev_login_role": "consulta"
    })
    client = TestClient(create_app(settings, mkd=mkd, store=store), follow_redirects=False)

    response = client.get("/auth/login")

    assert response.status_code == 303 and response.headers["location"] == "/cards"
    sess = store.get(client.cookies.get(settings.session_cookie))
    assert sess is not None and sess.data["user"]["username"] == "dev-local"
    assert sess.data["roles"] == ["consulta"]


@pytest.mark.parametrize("base_url,cookie_secure", [
    ("https://banca.test", True),
    ("http://localhost.attacker", False),
    ("http://127.0.0.1.nip.io", False),
    ("http://localhost:8000", True),
])
def test_login_local_rechaza_configuracion_no_segura(env, base_url, cookie_secure):
    _, store, mkd, settings = env
    settings = settings.model_copy(update={
        "app_base_url": base_url, "cookie_secure": cookie_secure, "dev_login_role": "consulta"
    })

    with pytest.raises(RuntimeError, match="DEV_LOGIN_ROLE"):
        create_app(settings, mkd=mkd, store=store)


def test_csrf_rechaza_origin_y_referer_ajenos(env):
    client, csrf = login(env, "gestion")
    r1 = client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": csrf},
                     headers={"Origin": "https://atacante.test"})
    r2 = client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": csrf},
                     headers={"Referer": "https://atacante.test/form"})
    assert r1.status_code == 403 and r2.status_code == 403
    assert env[2].calls == []


def test_doble_envio_crear_tarjeta_virtual_bloqueado(env):
    client, csrf = login(env, "gestion")
    review = client.post("/virtual-cards/review", data={
        "csrf_token": csrf, "usage_type": "SINGLE_USE", "limit": "50.00", "expires_in_days": "30"
    })
    assert review.status_code == 200
    m = re.search(r'name="idem_nonce" value="([^"]+)"', review.text)
    assert m is not None
    nonce = m.group(1)

    payload = {"csrf_token": csrf, "idem_nonce": nonce, "usage_type": "SINGLE_USE",
               "limit": "50.00", "expires_in_days": "30"}
    first = client.post("/virtual-cards/create", data=payload)
    second = client.post("/virtual-cards/create", data=payload)
    assert first.status_code == 303 and second.status_code == 303
    assert len(env[2].calls) == 1
    assert "ya fue enviada" in client.get("/cards").text


def test_doble_envio_accion_tarjeta_bloqueado(env):
    client, csrf = login(env, "gestion")
    page = client.get(f"/cards/{CARD_ID}/revoke")
    m = re.search(r'name="idem_nonce" value="([^"]+)"', page.text)
    assert m is not None
    nonce = m.group(1)

    client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": csrf, "idem_nonce": nonce})
    client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": csrf, "idem_nonce": nonce})
    assert env[2].calls == [("revoke", CARD_ID)]


def test_desbloqueo_valida_motivo_y_solo_main(env):
    client, csrf = login(env, "gestion")
    bad_card = client.post(f"/cards/{CARD_ID}/unblock", data={"csrf_token": csrf, "reason": "Motivo válido"})
    assert bad_card.status_code == 303 and env[2].calls == []

    short_reason = client.post(f"/cards/{MAIN_ID}/unblock", data={"csrf_token": csrf, "reason": "ab"})
    assert short_reason.status_code == 303 and short_reason.headers["location"] == f"/cards/{MAIN_ID}/unblock"
    assert env[2].calls == []

    ok = client.post(f"/cards/{MAIN_ID}/unblock", data={"csrf_token": csrf, "reason": "Tarjeta bloqueada por error"})
    assert ok.status_code == 303
    assert env[2].calls == [("unblock", MAIN_ID, "Tarjeta bloqueada por error")]


def test_filtros_movimientos_fecha_invalida_avisa(env):
    client, _ = login(env, "consulta")
    r = client.get("/transactions?from=2026-12-10&to=2026-12-01")
    assert r.status_code == 200 and "posterior" in r.text


def test_health_ok(env):
    client = TestClient(env[0])
    r = client.get("/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}
