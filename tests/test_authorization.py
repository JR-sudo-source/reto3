"""Comprueba qué páginas y operaciones permite cada rol de banca."""
import re

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from .conftest import ALERT_ID, CARD_ID, MAIN_ID, TRANSACTION_ID, login


def test_sin_sesion_no_accede_a_datos(env):
    """Una persona sin sesión no debe ver datos ni ejecutar operaciones."""
    client = TestClient(env[0], follow_redirects=False)
    r = client.get("/cards")
    assert r.status_code == 401 and "4111" not in r.text
    assert client.post(f"/cards/{CARD_ID}/revoke").status_code == 401


def test_consulta_puede_ver_y_numero_enmascarado(env):
    """Consulta ve tarjetas, pero nunca el número completo ni controles de gestión."""
    client, _ = login(env, "consulta")
    r = client.get("/cards")
    assert r.status_code == 200 and "•••• 1111" in r.text
    assert "4111111111111111" not in r.text
    assert "Crear tarjeta virtual" not in r.text  # no se ofrecen acciones de gestión


def test_consulta_no_puede_operar_por_peticion_directa(env):
    """Ocultar botones no basta: el servidor también rechaza peticiones de consulta."""
    client, csrf = login(env, "consulta")
    for path in (f"/cards/{CARD_ID}/revoke", "/virtual-cards/create", "/virtual-cards/review"):
        r = client.post(path, data={"csrf_token": csrf, "usage_type": "PERMANENT", "limit": "10"})
        assert r.status_code == 403
    assert client.get(f"/cards/{CARD_ID}/revoke").status_code == 403
    assert env[2].calls == []


def test_gestion_sin_csrf_es_rechazado(env):
    """Los formularios de gestión requieren un token CSRF correcto."""
    client, _ = login(env, "gestion")
    assert client.post(f"/cards/{CARD_ID}/revoke", data={}).status_code == 403
    assert client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": "falso"}).status_code == 403
    assert env[2].calls == []


def test_gestion_revoca_con_confirmacion_previa(env):
    """Gestión puede revocar una virtual tras revisar una página de confirmación."""
    client, csrf = login(env, "gestion")
    page = client.get(f"/cards/{CARD_ID}/revoke")
    assert page.status_code == 200 and CARD_ID in page.text  # identifica la tarjeta
    r = client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": csrf})
    assert r.status_code == 303 and env[2].calls == [("revoke", CARD_ID)]


def test_tarjeta_ajena_al_grupo_da_404(env):
    """No se opera una tarjeta que no aparece en el listado del grupo MKD."""
    client, csrf = login(env, "gestion")
    other = "33333333-3333-4333-8333-333333333333"
    assert client.post(f"/cards/{other}/revoke", data={"csrf_token": csrf}).status_code == 404
    assert client.post("/cards/no-es-uuid/revoke", data={"csrf_token": csrf}).status_code == 404
    assert env[2].calls == []


def test_rol_desconocido_se_deniega_por_defecto(env):
    """Un rol distinto a consulta/gestión no obtiene acceso."""
    client, _ = login(env, "admin")
    assert client.get("/cards").status_code == 403


def test_permisos_bancarios_corresponden_a_roles_keycloak(env):
    """Comprueba que los permisos de pantalla coinciden con la matriz de roles."""
    from app.security.rbac import user_permissions

    settings = env[3]
    consulta = user_permissions(settings, ["consulta"])
    gestion = user_permissions(settings, ["gestion"])
    assert consulta == {"cards:read", "transactions:read", "alerts:read"}
    assert gestion == consulta | {
        "cards:create_virtual", "cards:revoke", "cards:unblock", "cards:authorize", "alerts:acknowledge"
    }


def test_detalles_de_tarjeta_movimiento_y_alerta_solo_muestran_datos_del_grupo(env):
    """Los roles de consulta pueden abrir detalles dentro del grupo configurado en MKD."""
    client, _ = login(env, "consulta")

    card = client.get(f"/cards/{CARD_ID}")
    transaction = client.get(f"/transactions/{TRANSACTION_ID}")
    alert = client.get(f"/alerts/{ALERT_ID}")

    assert card.status_code == 200 and CARD_ID in card.text
    assert transaction.status_code == 200 and "Comercio de prueba" in transaction.text
    assert alert.status_code == 200 and "Llamar al titular" in alert.text
    assert "Confirmar alerta" not in alert.text
    assert client.get("/cards/no-es-uuid").status_code == 404


def test_perfil_muestra_identidad_y_scopes_del_grupo_mkd(env):
    """El perfil diferencia el rol de Keycloak del grupo de las credenciales de servidor."""
    client, _ = login(env, "consulta")

    page = client.get("/perfil")

    assert page.status_code == 200
    assert "Grupo de prueba" in page.text and "cards:write" in page.text


def test_consulta_no_puede_simular_compra_ni_confirmar_alerta(env):
    """Las operaciones nuevas de escritura quedan prohibidas para el rol de consulta."""
    client, csrf = login(env, "consulta")

    assert client.get(f"/cards/{CARD_ID}/authorize").status_code == 403
    assert client.post(f"/cards/{CARD_ID}/authorize/review", data={"csrf_token": csrf}).status_code == 403
    assert client.post(f"/alerts/{ALERT_ID}/acknowledge", data={"csrf_token": csrf}).status_code == 403
    assert env[2].calls == []


def test_gestion_simula_compra_con_revision_csrf_y_nonce_de_un_solo_uso(env):
    """La compra pasa por revisión y la misma confirmación no se envía dos veces."""
    client, csrf = login(env, "gestion")
    form = client.get(f"/cards/{CARD_ID}/authorize")
    assert form.status_code == 200 and "Simular compra" in form.text

    review = client.post(f"/cards/{CARD_ID}/authorize/review", data={
        "csrf_token": csrf, "amount": "25,50", "merchant_name": "Tienda", "merchant_country": "es", "mcc": "5411",
    })
    assert review.status_code == 200 and "Confirmar simulación" in review.text
    nonce_match = re.search(r'name="idem_nonce" value="([^"]+)"', review.text)
    assert nonce_match is not None
    payload = {"csrf_token": csrf, "idem_nonce": nonce_match.group(1), "amount": "25.50",
               "merchant_name": "Tienda", "merchant_country": "ES", "mcc": "5411"}

    first = client.post(f"/cards/{CARD_ID}/authorize/submit", data=payload)
    second = client.post(f"/cards/{CARD_ID}/authorize/submit", data=payload)

    assert first.status_code == 303 and first.headers["location"] == f"/transactions/{TRANSACTION_ID}"
    assert second.status_code == 303
    assert env[2].calls == [("authorize", CARD_ID, {
        "amount": "25.50", "merchant_name": "Tienda", "merchant_country": "ES", "mcc": "5411",
    })]


def test_gestion_solo_simula_compras_con_tarjeta_virtual_activa(env):
    """No se envían compras de prueba sobre la tarjeta principal o tarjetas cerradas."""
    client, csrf = login(env, "gestion")
    assert client.get(f"/cards/{MAIN_ID}/authorize").headers["location"] == "/cards"
    env[2].cards[1]["status"] = "REVOKED"
    assert client.get(f"/cards/{CARD_ID}/authorize").headers["location"] == "/cards"
    assert client.post(f"/cards/{CARD_ID}/authorize/review", data={
        "csrf_token": csrf, "amount": "10", "merchant_name": "Tienda", "mcc": "5411",
    }).headers["location"] == "/cards"
    assert env[2].calls == []


def test_gestion_confirma_alerta_con_csrf_y_nonce_de_un_solo_uso(env):
    """La confirmación de una alerta se registra en MKD y no acepta reenvíos."""
    client, csrf = login(env, "gestion")
    page = client.get(f"/alerts/{ALERT_ID}")
    nonce_match = re.search(r'name="idem_nonce" value="([^"]+)"', page.text)
    assert nonce_match is not None
    payload = {"csrf_token": csrf, "idem_nonce": nonce_match.group(1)}

    first = client.post(f"/alerts/{ALERT_ID}/acknowledge", data=payload)
    second = client.post(f"/alerts/{ALERT_ID}/acknowledge", data=payload)

    assert first.status_code == 303 and first.headers["location"] == f"/alerts/{ALERT_ID}"
    assert second.status_code == 303
    assert env[2].calls == [("acknowledge_alert", ALERT_ID)]


def test_alerta_ya_confirmada_no_se_vuelve_a_enviar(env):
    """Un estado ya confirmado oculta el botón y bloquea un POST fabricado."""
    client, csrf = login(env, "gestion")
    env[2].acknowledged_alerts.add(ALERT_ID)

    page = client.get(f"/alerts/{ALERT_ID}")
    response = client.post(f"/alerts/{ALERT_ID}/acknowledge", data={"csrf_token": csrf, "idem_nonce": "inventado"})

    assert "Confirmar alerta" not in page.text
    assert response.status_code == 303
    assert env[2].calls == []


def test_gestion_no_puede_bloquear_tarjetas(env):
    """La gestión no ofrece el bloqueo ni permite solicitarlo directamente."""
    client, csrf = login(env, "gestion")
    page = client.get("/cards")
    assert "Bloquear" not in page.text
    assert client.get(f"/cards/{MAIN_ID}/block").status_code == 404
    assert client.post(f"/cards/{MAIN_ID}/block", data={"csrf_token": csrf}).status_code == 404
    assert env[2].calls == []


def test_lista_vacia_y_fallo_de_conexion(env):
    """La página distingue una lista vacía de una caída de MKD."""
    from app.mkd.client import MKDUnavailable
    client, _ = login(env, "consulta")
    env[2].cards = []
    assert "ninguna tarjeta" in client.get("/cards").text
    env[2].error = MKDUnavailable("x")
    r = client.get("/cards")
    assert r.status_code == 503 and "Reintentar" in r.text


def test_operacion_rechazada_no_se_presenta_como_exito(env):
    """Un rechazo del banco se comunica como fallo, no como una operación completada."""
    from app.mkd.client import MKDRejected
    client, csrf = login(env, "gestion")

    async def boom(card_id):
        raise MKDRejected("El banco ha rechazado la operación.", 409)
    env[2].revoke = boom
    client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": csrf})
    page = client.get("/cards")
    assert "No se ha realizado la operación" in page.text and "Tarjeta revocada" not in page.text


def test_logout_requiere_post_con_csrf(env):
    """Cerrar sesión solo acepta POST y también protege el formulario contra CSRF."""
    client, csrf = login(env, "consulta")
    assert client.get("/auth/logout").status_code == 405
    assert client.post("/auth/logout", data={}).status_code == 403


def test_login_local_usa_rol_configurado_sin_keycloak(env):
    """El acceso de desarrollo funciona solo con el rol local configurado."""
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
    """El modo local no debe activarse con un dominio público ni cookie incompatible."""
    _, store, mkd, settings = env
    settings = settings.model_copy(update={
        "app_base_url": base_url, "cookie_secure": cookie_secure, "dev_login_role": "consulta"
    })

    with pytest.raises(RuntimeError, match="DEV_LOGIN_ROLE"):
        create_app(settings, mkd=mkd, store=store)


def test_csrf_rechaza_origin_y_referer_ajenos(env):
    """Un formulario enviado desde otro sitio debe rechazarse aunque conozca la sesión."""
    client, csrf = login(env, "gestion")
    r1 = client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": csrf},
                     headers={"Origin": "https://atacante.test"})
    r2 = client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": csrf},
                     headers={"Referer": "https://atacante.test/form"})
    assert r1.status_code == 403 and r2.status_code == 403
    assert env[2].calls == []


def test_doble_envio_crear_tarjeta_virtual_bloqueado(env):
    """Un formulario de creación confirmado dos veces solo llama una vez a MKD."""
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
    """Un nonce de confirmación de acción se consume después de usarlo."""
    client, csrf = login(env, "gestion")
    page = client.get(f"/cards/{CARD_ID}/revoke")
    m = re.search(r'name="idem_nonce" value="([^"]+)"', page.text)
    assert m is not None
    nonce = m.group(1)

    client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": csrf, "idem_nonce": nonce})
    client.post(f"/cards/{CARD_ID}/revoke", data={"csrf_token": csrf, "idem_nonce": nonce})
    assert env[2].calls == [("revoke", CARD_ID)]


def test_desbloqueo_valida_motivo_y_solo_main(env):
    """La solicitud requiere una tarjeta principal bloqueada y un motivo válido."""
    client, csrf = login(env, "gestion")
    bad_card = client.post(f"/cards/{CARD_ID}/unblock", data={"csrf_token": csrf, "reason": "Motivo válido"})
    assert bad_card.status_code == 303 and env[2].calls == []

    env[2].cards[0]["status"] = "BLOCKED"
    short_reason = client.post(f"/cards/{MAIN_ID}/unblock", data={"csrf_token": csrf, "reason": "ab"})
    assert short_reason.status_code == 303 and short_reason.headers["location"] == f"/cards/{MAIN_ID}/unblock"
    assert env[2].calls == []

    ok = client.post(f"/cards/{MAIN_ID}/unblock", data={"csrf_token": csrf, "reason": "Tarjeta bloqueada por error"})
    assert ok.status_code == 303
    assert env[2].calls == [("unblock", MAIN_ID, "Tarjeta bloqueada por error")]


def test_tarjeta_principal_activa_no_ofrece_ni_acepta_desbloqueo(env):
    """Una tarjeta principal activa no muestra ni admite la solicitud de desbloqueo."""
    client, csrf = login(env, "gestion")

    cards = client.get("/cards")
    detail = client.get(f"/cards/{MAIN_ID}")
    confirm = client.get(f"/cards/{MAIN_ID}/unblock")
    submit = client.post(f"/cards/{MAIN_ID}/unblock", data={
        "csrf_token": csrf, "reason": "Solicito el desbloqueo",
    })

    assert "Solicitar desbloqueo" not in cards.text
    assert "Solicitar desbloqueo" not in detail.text
    assert confirm.status_code == 303 and confirm.headers["location"] == "/cards"
    assert submit.status_code == 303 and submit.headers["location"] == "/cards"
    assert env[2].calls == []


def test_filtros_movimientos_fecha_invalida_avisa(env):
    """El rango de fechas invertido se ignora y se informa a la persona."""
    client, _ = login(env, "consulta")
    r = client.get("/transactions?from=2026-12-10&to=2026-12-01")
    assert r.status_code == 200 and "posterior" in r.text


def test_health_ok(env):
    """La ruta de salud confirma que la aplicación puede consultar su base."""
    client = TestClient(env[0])
    r = client.get("/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}
