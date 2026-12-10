"""Normalización tolerante de las respuestas (si un dato falta se muestra "No disponible", nunca se inventa)
y validación estricta de las entradas del usuario."""
import re
from datetime import datetime
from decimal import Decimal, InvalidOperation

from .models import Alert, Card, GroupIdentity, Transaction

TX_STATUS = ("AUTHORIZED", "DECLINED", "SETTLED")
RISK_LEVELS = ("LOW", "MEDIUM", "HIGH")
ALERT_STATUS = ("OPEN", "ACKNOWLEDGED")
SEVERITIES = ("LOW", "MEDIUM", "HIGH")


def pick(d: dict, *keys):
    """Devuelve el primer campo disponible entre varios nombres posibles de la API."""
    for k in keys:
        v = d.get(k)
        if v not in (None, ""):
            return v
    return None


def text(v) -> str | None:
    """Convierte un dato en texto, manteniendo como vacío un valor que no existe."""
    return None if v in (None, "") else str(v)


def upper(v) -> str | None:
    """Normaliza valores textuales como estados a mayúsculas."""
    t = text(v)
    return t.upper() if t else None


def fmt_dt(v) -> str | None:
    """Muestra fechas de la API en formato día/mes/año sin perder una fecha inválida."""
    if v in (None, ""):
        return None
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return str(v)


def mask_card(c: dict) -> str | None:
    """Devuelve siempre '•••• 1234' (solo últimos 4 dígitos), aunque la API enviara el número completo."""
    raw = pick(c, "masked_pan", "masked_number", "number_masked", "pan_masked", "card_number", "number", "pan",
               "last4", "last_four", "last_digits")
    digits = re.sub(r"\D", "", str(raw or ""))[-4:]
    return f"•••• {digits}" if len(digits) == 4 else None


def view_card(c: dict) -> Card:
    """Convierte el JSON de MKD en un objeto tarjeta tipado y listo para la aplicación."""
    ctype = upper(pick(c, "type", "card_type"))
    single = c.get("is_single_use")
    usage = upper(pick(c, "usage_type", "usage"))
    if usage is None and ctype == "VIRTUAL" and isinstance(single, bool):
        usage = "SINGLE_USE" if single else "PERMANENT"
    labels = {"SINGLE_USE": "Un solo uso", "PERMANENT": "Permanente"}
    return Card(
        id=str(c.get("id", "")).lower(),
        type=ctype,
        status=upper(c.get("status")),
        usage=usage,
        usage_label=labels.get(usage) if ctype != "MAIN" else "No aplica",
        masked=mask_card(c),
        available=text(pick(c, "available_limit")),
        limit=text(pick(c, "credit_limit", "limit", "spending_limit")),
        expires=fmt_dt(pick(c, "expires_at", "expiry_date", "expiration_date")),
        restriction=text(pick(c, "merchant_restriction")),
        allowed_mcc=text(pick(c, "allowed_mcc")),
        last_used=fmt_dt(pick(c, "last_used_at")),
        created=fmt_dt(pick(c, "created_at")),
        updated=fmt_dt(pick(c, "updated_at")),
    )


def view_tx(t: dict) -> Transaction:
    """Convierte el JSON de MKD en un objeto movimiento tipado."""
    amount, cur = pick(t, "amount"), pick(t, "currency")
    score = pick(t, "risk_score")
    risk = upper(pick(t, "risk_level"))
    flags = t.get("risk_flags")
    return Transaction(
        id=text(t.get("id")),
        card_id=text(t.get("card_id")),
        date=fmt_dt(pick(t, "created_at", "timestamp", "date", "authorized_at")),
        amount=f"{amount} {cur}".strip() if amount is not None and cur else text(amount),
        currency=text(cur),
        merchant=text(pick(t, "merchant_name", "merchant", "description")),
        merchant_country=text(pick(t, "merchant_country")),
        mcc=text(pick(t, "mcc")),
        status=upper(t.get("status")),
        risk=f"{risk} ({score})" if risk and score is not None else risk,
        risk_flags=tuple(str(flag) for flag in flags) if isinstance(flags, list) else (),
        created_by=text(t.get("created_by")),
        settled_at=fmt_dt(t.get("settled_at")),
        scenario_run_id=text(t.get("scenario_run_id")),
    )


def view_alert(a: dict) -> Alert:
    """Convierte el JSON de MKD en un objeto alerta tipado."""
    return Alert(
        id=text(a.get("id")),
        transaction_id=text(a.get("transaction_id")),
        type=upper(a.get("type")),
        title=text(a.get("title")),
        description=text(a.get("description")),
        recommended_action=text(a.get("recommended_action")),
        date=fmt_dt(pick(a, "created_at", "timestamp", "date")),
        resolved_at=fmt_dt(a.get("resolved_at")),
        scenario_run_id=text(a.get("scenario_run_id")),
        severity=upper(pick(a, "severity", "level")),
        status=upper(a.get("status")),
        message=text(pick(a, "message", "description", "title", "type")),
    )


def view_group_identity(data: dict) -> GroupIdentity:
    """Convierte la identidad MKD en un objeto tipado sin mezclarla con roles de Keycloak."""
    scopes = data.get("scopes")
    return GroupIdentity(
        group_id=text(data.get("group_id")),
        code=text(data.get("code")),
        name=text(data.get("name")),
        company_name=text(data.get("company_name")),
        scopes=tuple(str(scope) for scope in scopes) if isinstance(scopes, list) else (),
    )


def validate_virtual(form: dict) -> tuple[dict | None, list[str]]:
    """Valida la creación de una tarjeta virtual con los límites observados en la API."""
    errors: list[str] = []
    # Se limpian espacios antes de validar para tratar igual " 5411 " y "5411".
    clean = {k: (str(v).strip() or None) if v is not None else None for k, v in form.items()}
    usage = clean.get("usage_type")
    if usage not in ("PERMANENT", "SINGLE_USE"):
        errors.append("Elige el tipo de tarjeta: permanente o de un solo uso.")
    limit = None
    try:
        limit = Decimal((clean.get("limit") or "").replace(",", "."))
        if not limit.is_finite() or not (0 < limit <= 5000) or limit != limit.quantize(Decimal("0.01")):
            raise InvalidOperation
    except InvalidOperation:
        errors.append("El límite debe ser un importe mayor que 0 y de hasta 5000, con dos decimales como máximo.")
    days = None
    if clean.get("expires_in_days"):
        try:
            days = int(clean["expires_in_days"])
            if not 1 <= days <= 1095:
                raise ValueError
            if usage == "SINGLE_USE" and days > 90:
                errors.append("Las tarjetas de un solo uso admiten como máximo 90 días de validez.")
        except ValueError:
            errors.append("Los días de validez deben ser un número entero entre 1 y 1095.")
    mcc = clean.get("allowed_mcc")
    if mcc and not re.fullmatch(r"\d{4}", mcc):
        errors.append("El MCC permitido debe tener exactamente 4 dígitos.")
    merchant = clean.get("merchant_restriction")
    if merchant and (len(merchant) > 120 or re.search(r"[\x00-\x1f\x7f]", merchant)):
        errors.append("El comercio permitido admite hasta 120 caracteres sin caracteres de control.")
    if errors:
        return None, errors
    return {"usage_type": usage, "limit": limit, "expires_in_days": days,
            "allowed_mcc": mcc, "merchant_restriction": merchant}, []


def build_virtual_payload(c: dict) -> dict:
    """Único punto que construye el cuerpo de POST /cards/virtual (ajústalo si el contrato difiere)."""
    # Solo se incluyen restricciones opcionales cuando el usuario realmente las indicó.
    payload = {"usage_type": c["usage_type"], "limit": round(float(c["limit"]), 2)}
    if c["expires_in_days"]:
        payload["expires_in_days"] = c["expires_in_days"]
    if c["allowed_mcc"]:
        payload["allowed_mcc"] = c["allowed_mcc"]  # la API lo devuelve como texto, p. ej. "5411"
    if c["merchant_restriction"]:
        payload["merchant_restriction"] = c["merchant_restriction"]
    return payload


def validate_authorization(form: dict) -> tuple[dict | None, list[str]]:
    """Valida los datos que la API requiere para simular una compra con tarjeta virtual."""
    clean = {k: (str(v).strip() or None) if v is not None else None for k, v in form.items()}
    errors: list[str] = []
    try:
        amount = Decimal((clean.get("amount") or "").replace(",", "."))
        if not amount.is_finite() or not (0 < amount <= 5000):
            raise InvalidOperation
    except InvalidOperation:
        amount = None
        errors.append("El importe debe ser mayor que 0 y no superar 5000.")

    merchant = clean.get("merchant_name") or ""
    if not 2 <= len(merchant) <= 120:
        errors.append("El nombre del comercio debe tener entre 2 y 120 caracteres.")

    country = clean.get("merchant_country") or "ES"
    if len(country) != 2:
        errors.append("El país del comercio debe tener exactamente 2 caracteres.")

    mcc = clean.get("mcc") or ""
    if not re.fullmatch(r"\d{4}", mcc):
        errors.append("El MCC debe tener exactamente 4 dígitos.")

    if errors:
        return None, errors
    return {
        "amount": format(amount, "f"),
        "merchant_name": merchant,
        "merchant_country": country.upper(),
        "mcc": mcc,
    }, []
