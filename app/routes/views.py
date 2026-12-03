"""Páginas de consulta y operaciones de banca disponibles según el rol."""
import uuid
from datetime import date
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse

from .. import audit
from ..mkd import schemas as sc
from ..mkd.client import MKDError, MKDRejected, MKDUnavailable
from ..security.rbac import check_csrf, consume_nonce, issue_nonce, manage_access, view_access
from ..web import flash, now_str, render

router = APIRouter()
ACTIONS = {"unblock": "Solicitar desbloqueo", "revoke": "Revocar tarjeta virtual"}
PAGE = 25


def _uuid(value: str) -> str:
    """Normaliza un identificador de recurso; uno mal formado se trata como no encontrado."""
    try:
        return str(uuid.UUID(value))
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(404)


async def _find_card(request: Request, card_id: str) -> dict:
    """La tarjeta debe pertenecer al grupo (aparecer en el listado de las credenciales del servidor)."""
    cid = _uuid(card_id)
    for raw in await request.app.state.mkd.list_cards():
        card = sc.view_card(raw)
        if card["id"] == cid:
            return card
    raise HTTPException(404)


def _problem(action: str, card: dict) -> str | None:
    """Comprueba que la operación solicitada corresponde al tipo y estado de la tarjeta."""
    t, st = card["type"], card["status"]
    if action == "unblock":
        if t != "MAIN":
            return "Solo se puede solicitar el desbloqueo de la tarjeta principal."
        if st != "BLOCKED":
            return "Solo se puede solicitar el desbloqueo de una tarjeta bloqueada."
    if action == "revoke":
        if t not in (None, "VIRTUAL"):
            return "Solo se pueden revocar tarjetas virtuales."
        if st in ("REVOKED", "USED"):
            return "Esta tarjeta ya no está activa."
    return None


# ------------------------------------------------------------------ lectura
@router.get("/cards")
async def cards_page(request: Request, sess=Depends(view_access)):
    """Muestra tarjetas devueltas por MKD para las credenciales de este grupo."""
    cards = [sc.view_card(c) for c in await request.app.state.mkd.list_cards()]
    return render(request, "cards.html", sess, active="cards", cards=cards, fetched=now_str())


@router.get("/cards/{card_id}")
async def card_detail(request: Request, card_id: str, sess=Depends(view_access)):
    """Muestra el detalle completo de una tarjeta que pertenece al grupo MKD."""
    card = await _find_card(request, card_id)
    card = sc.view_card(await request.app.state.mkd.get_card(card["id"]))
    return render(request, "card_detail.html", sess, active="cards", card=card)


@router.get("/perfil")
async def perfil_page(request: Request, sess=Depends(view_access)):
    """Muestra los permisos de Keycloak y el grupo asociado a las credenciales MKD."""
    identity = await request.app.state.mkd.get_group_identity()
    return render(request, "perfil.html", sess, active="perfil", mkd_identity=identity)


def _filters(value, allowed):
    """Acepta un filtro solo si está entre los valores conocidos por la aplicación."""
    return value.upper() if value and value.upper() in allowed else None


def _date(value):
    """Devuelve una fecha válida en formato ISO; un valor incorrecto se ignora."""
    try:
        return date.fromisoformat(value).isoformat() if value else None
    except ValueError:
        return None


@router.get("/transactions")
async def transactions_page(request: Request, status: str | None = None, risk_level: str | None = None,
                            date_from: str | None = Query(None, alias="from"),
                            date_to: str | None = Query(None, alias="to"),
                            offset: int = Query(0, ge=0, le=100000), sess=Depends(view_access)):
    """Lista movimientos filtrados y paginados; los filtros se envían a MKD."""
    parsed_from, parsed_to = _date(date_from), _date(date_to)
    filter_error = None
    if (date_from and not parsed_from) or (date_to and not parsed_to):
        # No se envía un rango incompleto a MKD: se informa y se deja el filtro de fecha vacío.
        filter_error = "Formato de fecha no válido; se ha ignorado el filtro de fecha."
    elif parsed_from and parsed_to and parsed_from > parsed_to:
        filter_error = "La fecha 'Desde' no puede ser posterior a 'Hasta'; se ha ignorado el rango."
        parsed_from, parsed_to = None, None
    f = {"status": _filters(status, sc.TX_STATUS), "risk_level": _filters(risk_level, sc.RISK_LEVELS),
         "from": parsed_from, "to": parsed_to}
    params = {k: v for k, v in f.items() if v}
    rows = await request.app.state.mkd.list_transactions(limit=PAGE, offset=offset, **params)
    return render(request, "transactions.html", sess, active="transactions", rows=[sc.view_tx(r) for r in rows],
                  f=f, offset=offset, page=PAGE, more=len(rows) >= PAGE, fetched=now_str(),
                  statuses=sc.TX_STATUS, risks=sc.RISK_LEVELS, qs=urlencode(params), filter_error=filter_error)


@router.get("/transactions/{transaction_id}")
async def transaction_detail(request: Request, transaction_id: str, sess=Depends(view_access)):
    """Muestra los datos completos de una transacción devuelta por MKD."""
    tid = _uuid(transaction_id)
    try:
        raw = await request.app.state.mkd.get_transaction(tid)
    except MKDRejected as e:
        if e.status == 404:
            raise HTTPException(404) from e
        raise
    tx = sc.view_tx(raw)
    return render(request, "transaction_detail.html", sess, active="transactions", tx=tx)


@router.get("/alerts")
async def alerts_page(request: Request, status: str | None = None, severity: str | None = None,
                      offset: int = Query(0, ge=0, le=100000), sess=Depends(view_access)):
    """Lista alertas con filtros permitidos y un máximo fijo de resultados por página."""
    f = {"status": _filters(status, sc.ALERT_STATUS), "severity": _filters(severity, sc.SEVERITIES)}
    params = {k: v for k, v in f.items() if v}
    rows = await request.app.state.mkd.list_alerts(limit=PAGE, offset=offset, **params)
    return render(request, "alerts.html", sess, active="alerts", rows=[sc.view_alert(r) for r in rows], f=f,
                  offset=offset, page=PAGE, more=len(rows) >= PAGE, fetched=now_str(),
                  statuses=sc.ALERT_STATUS, severities=sc.SEVERITIES, qs=urlencode(params))


@router.get("/alerts/{alert_id}")
async def alert_detail(request: Request, alert_id: str, sess=Depends(view_access)):
    """Muestra el detalle de una alerta y, para gestión, permite confirmarla."""
    aid = _uuid(alert_id)
    alert = await _read_alert(request, aid)
    ack_nonce = None
    if request.app.state.settings.role_gestion in sess.data.get("roles", []) \
            and alert["status"] == "OPEN":
        ack_nonce = issue_nonce(sess, f"ack_alert:{aid}")
    return render(request, "alert_detail.html", sess, active="alerts", alert=alert, ack_nonce=ack_nonce)


async def _read_alert(request: Request, alert_id: str) -> dict:
    """Lee una alerta y conserva el 404 cuando MKD no la encuentra para este grupo."""
    try:
        raw = await request.app.state.mkd.get_alert(alert_id)
    except MKDRejected as e:
        if e.status == 404:
            raise HTTPException(404) from e
        raise
    return sc.view_alert(raw)


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(request: Request, alert_id: str, csrf_token: str = Form(""),
                            idem_nonce: str = Form(""), sess=Depends(manage_access)):
    """Confirma una alerta con protección CSRF y contra envíos repetidos."""
    check_csrf(request, sess, csrf_token)
    aid = _uuid(alert_id)
    alert = await _read_alert(request, aid)
    if alert["status"] != "OPEN":
        flash(sess, "error", "Solo se pueden confirmar alertas que estén abiertas.")
        return RedirectResponse(f"/alerts/{aid}", 303)
    nonce_key = f"ack_alert:{aid}"
    if not idem_nonce or not consume_nonce(sess, nonce_key, idem_nonce):
        flash(sess, "error", "Esta operación ya fue enviada. Actualiza la alerta antes de reintentarla.")
        return RedirectResponse(f"/alerts/{aid}", 303)

    user = sess.data["user"]["username"]
    try:
        result = await request.app.state.mkd.acknowledge_alert(aid)
    except MKDRejected as e:
        audit.event("manage_operation", user, "acknowledge_alert", "rejected", alert=aid, status=e.status)
        if e.status == 404:
            raise HTTPException(404) from e
        flash(sess, "error", f"No se ha podido confirmar la alerta. {e.user_message}")
    except MKDUnavailable:
        audit.event("manage_operation", user, "acknowledge_alert", "unavailable", alert=aid)
        flash(sess, "error", "No se ha podido confirmar la operación porque MKD Fintech no responde. "
                             "Actualiza la alerta antes de reintentarla.")
    except MKDError as e:
        audit.event("manage_operation", user, "acknowledge_alert", "error", alert=aid, status=e.status)
        flash(sess, "error", e.user_message)
    else:
        if isinstance(result, dict) and sc.upper(result.get("status")) == "ACKNOWLEDGED":
            audit.event("manage_operation", user, "acknowledge_alert", "ok", alert=aid)
            flash(sess, "ok", "Alerta confirmada.")
        else:
            audit.event("manage_operation", user, "acknowledge_alert", "unexpected_response", alert=aid)
            flash(sess, "warn", "La petición se envió, pero no se pudo comprobar el estado de la alerta. "
                                "Actualízala antes de repetir la operación.")
    return RedirectResponse(f"/alerts/{aid}", 303)


# ------------------------------------------------------------------ gestión: tarjetas virtuales
@router.get("/virtual-cards/new")
async def new_virtual(request: Request, sess=Depends(manage_access)):
    """Abre el formulario de creación; solo el rol gestion puede entrar."""
    return render(request, "new_card.html", sess, active="cards", review=False, values={}, errors=[])


@router.post("/virtual-cards/review")
async def review_virtual(request: Request, csrf_token: str = Form(""), usage_type: str = Form(""),
                         limit: str = Form(""), expires_in_days: str = Form(""), allowed_mcc: str = Form(""),
                         merchant_restriction: str = Form(""), sess=Depends(manage_access)):
    """Valida los datos y presenta una pantalla de revisión antes de crear la tarjeta."""
    check_csrf(request, sess, csrf_token)
    raw = {"usage_type": usage_type, "limit": limit, "expires_in_days": expires_in_days,
           "allowed_mcc": allowed_mcc, "merchant_restriction": merchant_restriction}
    clean, errors = sc.validate_virtual(raw)
    if errors:
        return render(request, "new_card.html", sess, status=400, active="cards", review=False, values=raw,
                      errors=errors)
    idem_nonce = issue_nonce(sess, "create_virtual")
    return render(request, "new_card.html", sess, active="cards", review=True, values=raw, errors=[], clean=clean,
                  idem_nonce=idem_nonce)


@router.post("/virtual-cards/create")
async def create_virtual(request: Request, csrf_token: str = Form(""), idem_nonce: str = Form(""),
                         usage_type: str = Form(""), limit: str = Form(""), expires_in_days: str = Form(""),
                         allowed_mcc: str = Form(""), merchant_restriction: str = Form(""),
                         sess=Depends(manage_access)):
    """Revalida y envía la creación a MKD; registra si se completó o falló."""
    check_csrf(request, sess, csrf_token)
    clean, errors = sc.validate_virtual({"usage_type": usage_type, "limit": limit,
                                         "expires_in_days": expires_in_days, "allowed_mcc": allowed_mcc,
                                         "merchant_restriction": merchant_restriction})  # se revalida siempre
    user = sess.data["user"]["username"]
    if errors:
        flash(sess, "error", "Los datos de la tarjeta no son válidos. No se ha creado ninguna tarjeta.")
        return RedirectResponse("/virtual-cards/new", 303)
    # Aunque el formulario ya se revisó, se validan otra vez los datos recibidos al confirmar.
    if not consume_nonce(sess, "create_virtual", idem_nonce):
        flash(sess, "error", "Esta operación ya fue enviada. Comprueba el listado de tarjetas antes de reintentar.")
        return RedirectResponse("/cards", 303)
    try:
        await request.app.state.mkd.create_virtual(sc.build_virtual_payload(clean))
    except MKDRejected as e:
        audit.event("manage_operation", user, "create_virtual_card", "rejected", status=e.status)
        flash(sess, "error", f"No se ha creado la tarjeta. {e.user_message}")
    except MKDUnavailable:
        audit.event("manage_operation", user, "create_virtual_card", "unavailable")
        flash(sess, "error", "No se ha podido confirmar la creación porque MKD Fintech no responde. "
                             "Revisa el listado antes de repetirla.")
    except MKDError as e:
        audit.event("manage_operation", user, "create_virtual_card", "error", status=e.status)
        flash(sess, "error", e.user_message)
    else:
        audit.event("manage_operation", user, "create_virtual_card", "ok", usage=clean["usage_type"])
        flash(sess, "ok", "Tarjeta virtual creada. El listado se ha consultado de nuevo en MKD Fintech.")
    return RedirectResponse("/cards", 303)


# ------------------------------------------------------------------ gestión: simular compras
def _authorization_card_problem(card: dict) -> str | None:
    """Limita la simulación de compras a tarjetas virtuales que estén activas."""
    if card["type"] != "VIRTUAL":
        return "Solo se pueden simular compras con tarjetas virtuales."
    if card["status"] != "ACTIVE":
        return "Solo se pueden simular compras con tarjetas virtuales activas."
    return None


@router.get("/cards/{card_id}/authorize")
async def authorize_form(request: Request, card_id: str, sess=Depends(manage_access)):
    """Abre el formulario para simular una compra con una tarjeta virtual activa."""
    card = await _find_card(request, card_id)
    problem = _authorization_card_problem(card)
    if problem:
        flash(sess, "error", problem)
        return RedirectResponse("/cards", 303)
    return render(request, "authorize.html", sess, active="cards", card=card, review=False, values={}, errors=[])


@router.post("/cards/{card_id}/authorize/review")
async def review_authorization(request: Request, card_id: str, csrf_token: str = Form(""),
                              amount: str = Form(""), merchant_name: str = Form(""),
                              merchant_country: str = Form(""), mcc: str = Form(""),
                              sess=Depends(manage_access)):
    """Valida los datos de compra y los presenta para revisión antes de enviarlos a MKD."""
    check_csrf(request, sess, csrf_token)
    card = await _find_card(request, card_id)
    problem = _authorization_card_problem(card)
    if problem:
        flash(sess, "error", problem)
        return RedirectResponse("/cards", 303)
    raw = {"amount": amount, "merchant_name": merchant_name, "merchant_country": merchant_country, "mcc": mcc}
    clean, errors = sc.validate_authorization(raw)
    if errors:
        return render(request, "authorize.html", sess, status=400, active="cards", card=card, review=False,
                      values=raw, errors=errors)
    idem_nonce = issue_nonce(sess, f"authorize:{card['id']}")
    return render(request, "authorize.html", sess, active="cards", card=card, review=True, values=raw,
                  clean=clean, idem_nonce=idem_nonce, errors=[])


@router.post("/cards/{card_id}/authorize/submit")
async def run_authorization(request: Request, card_id: str, csrf_token: str = Form(""),
                            idem_nonce: str = Form(""), amount: str = Form(""),
                            merchant_name: str = Form(""), merchant_country: str = Form(""),
                            mcc: str = Form(""), sess=Depends(manage_access)):
    """Revalida y envía la compra simulada; nunca permite repetir el mismo formulario."""
    check_csrf(request, sess, csrf_token)
    card = await _find_card(request, card_id)
    problem = _authorization_card_problem(card)
    if problem:
        flash(sess, "error", problem)
        return RedirectResponse("/cards", 303)
    clean, errors = sc.validate_authorization({
        "amount": amount, "merchant_name": merchant_name, "merchant_country": merchant_country, "mcc": mcc,
    })
    if errors:
        flash(sess, "error", "Los datos de la compra no son válidos. No se ha enviado ninguna operación.")
        return RedirectResponse(f"/cards/{card['id']}/authorize", 303)
    if not idem_nonce or not consume_nonce(sess, f"authorize:{card['id']}", idem_nonce):
        flash(sess, "error", "Esta operación ya fue enviada. Comprueba los movimientos antes de reintentarla.")
        return RedirectResponse("/transactions", 303)

    user = sess.data["user"]["username"]
    try:
        transaction = await request.app.state.mkd.authorize_transaction(card["id"], clean)
    except MKDRejected as e:
        audit.event("manage_operation", user, "authorize_transaction", "rejected", card=card["id"],
                    status=e.status)
        flash(sess, "error", f"No se ha podido simular la compra. {e.user_message}")
        return RedirectResponse(f"/cards/{card['id']}/authorize", 303)
    except MKDUnavailable:
        audit.event("manage_operation", user, "authorize_transaction", "unavailable", card=card["id"])
        flash(sess, "warn", "No se pudo confirmar el resultado porque MKD Fintech no responde. "
                            "Comprueba los movimientos antes de repetir la simulación.")
        return RedirectResponse("/transactions", 303)
    except MKDError as e:
        audit.event("manage_operation", user, "authorize_transaction", "error", card=card["id"], status=e.status)
        flash(sess, "error", e.user_message)
        return RedirectResponse("/transactions", 303)

    if not isinstance(transaction, dict) or not transaction.get("id"):
        audit.event("manage_operation", user, "authorize_transaction", "unexpected_response", card=card["id"])
        flash(sess, "warn", "La solicitud se envió, pero MKD no devolvió un identificador de movimiento. "
                            "Revisa los movimientos antes de repetirla.")
        return RedirectResponse("/transactions", 303)
    tx = sc.view_tx(transaction)
    try:
        transaction_id = _uuid(tx["id"])
    except HTTPException:
        audit.event("manage_operation", user, "authorize_transaction", "unexpected_response", card=card["id"])
        flash(sess, "warn", "La solicitud se envió, pero MKD devolvió un identificador de movimiento no válido. "
                            "Revisa los movimientos antes de repetirla.")
        return RedirectResponse("/transactions", 303)
    audit.event("manage_operation", user, "authorize_transaction", "ok", card=card["id"], status=tx["status"])
    flash(sess, "ok", f"Simulación completada. Resultado: {tx['status'] or 'no disponible'}.")
    return RedirectResponse(f"/transactions/{transaction_id}", 303)


# ------------------------------------------------------------------ gestión: desbloquear / revocar
@router.get("/cards/{card_id}/{action}")
async def confirm_action(request: Request, card_id: str, action: str, sess=Depends(manage_access)):
    """Muestra la tarjeta y pide confirmación antes de revocar o solicitar desbloqueo."""
    if action not in ACTIONS:
        raise HTTPException(404)
    card = await _find_card(request, card_id)
    problem = _problem(action, card)
    if problem:
        flash(sess, "error", problem)
        return RedirectResponse("/cards", 303)
    idem_nonce = issue_nonce(sess, f"action:{card['id']}:{action}")
    return render(request, "confirm.html", sess, active="cards", card=card, action=action, label=ACTIONS[action],
                  idem_nonce=idem_nonce)


@router.post("/cards/{card_id}/{action}")
async def run_action(request: Request, card_id: str, action: str, csrf_token: str = Form(""),
                     idem_nonce: str = Form(""), reason: str = Form(""), sess=Depends(manage_access)):
    """Ejecuta una operación autorizada y vuelve a consultar el estado real en MKD."""
    check_csrf(request, sess, csrf_token)
    if action not in ACTIONS:
        raise HTTPException(404)
    mkd = request.app.state.mkd
    card = await _find_card(request, card_id)
    problem = _problem(action, card)
    if problem:
        flash(sess, "error", problem)
        return RedirectResponse("/cards", 303)
    reason = reason.strip()
    if action == "unblock" and not 3 <= len(reason) <= 280:
        # El motivo explica a MKD por qué se solicita reactivar la tarjeta principal.
        flash(sess, "error", "Indica un motivo de entre 3 y 280 caracteres.")
        return RedirectResponse(f"/cards/{card['id']}/unblock", 303)
    if not consume_nonce(sess, f"action:{card['id']}:{action}", idem_nonce):
        flash(sess, "error", "Esta operación ya fue enviada. Comprueba el estado de la tarjeta antes de reintentar.")
        return RedirectResponse("/cards", 303)
    user = sess.data["user"]["username"]
    name = f"{action}_card"
    try:
        if action == "revoke":
            await mkd.revoke(card["id"])
        else:
            await mkd.unblock(card["id"], reason)
    except MKDRejected as e:
        audit.event("manage_operation", user, name, "rejected", card=card["id"], status=e.status)
        flash(sess, "error", f"No se ha realizado la operación. {e.user_message}")
    except MKDUnavailable:
        audit.event("manage_operation", user, name, "unavailable", card=card["id"])
        flash(sess, "error", "No se ha podido confirmar la operación porque MKD Fintech no responde. "
                             "Comprueba el estado de la tarjeta antes de repetirla.")
    except MKDError as e:
        audit.event("manage_operation", user, name, "error", card=card["id"], status=e.status)
        flash(sess, "error", e.user_message)
    else:
        audit.event("manage_operation", user, name, "ok", card=card["id"])
        try:  # se consulta de nuevo el estado real en MKD Fintech; nunca se simula en local
            state = sc.view_card(await mkd.get_card(card["id"]))["status"] or "no disponible"
        except MKDError:
            state = "no disponible"
        done = {"revoke": "Tarjeta revocada.",
                "unblock": "Solicitud de desbloqueo enviada a MKD Fintech."}[action]
        flash(sess, "ok", f"{done} Estado actual en MKD Fintech: {state}.")
    return RedirectResponse("/cards", 303)
