"""Objetos de dominio creados a partir de las respuestas de la API MKD."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Card:
    """Representa una tarjeta y sus datos listos para mostrar en la aplicación."""

    id: str
    type: str | None
    status: str | None
    usage: str | None
    usage_label: str | None
    masked: str | None
    available: str | None
    limit: str | None
    expires: str | None
    restriction: str | None
    allowed_mcc: str | None
    last_used: str | None
    created: str | None
    updated: str | None

    @property
    def can_request_unblock(self) -> bool:
        """Solo una tarjeta principal bloqueada admite una solicitud de desbloqueo."""
        return self.type == "MAIN" and self.status == "BLOCKED"

    @property
    def can_authorize(self) -> bool:
        """Solo se permite simular compras con tarjetas virtuales activas."""
        return self.type == "VIRTUAL" and self.status == "ACTIVE"

    @property
    def can_revoke(self) -> bool:
        """Las tarjetas virtuales usadas o revocadas ya no pueden revocarse."""
        return self.type == "VIRTUAL" and self.status not in ("REVOKED", "USED")


@dataclass(frozen=True)
class Transaction:
    """Representa un movimiento y la información de riesgo que devuelve MKD."""

    id: str | None
    card_id: str | None
    date: str | None
    amount: str | None
    currency: str | None
    merchant: str | None
    merchant_country: str | None
    mcc: str | None
    status: str | None
    risk: str | None
    risk_flags: tuple[str, ...]
    created_by: str | None
    settled_at: str | None
    scenario_run_id: str | None


@dataclass(frozen=True)
class Alert:
    """Representa una alerta de seguridad o riesgo creada por MKD."""

    id: str | None
    transaction_id: str | None
    type: str | None
    title: str | None
    description: str | None
    recommended_action: str | None
    date: str | None
    resolved_at: str | None
    scenario_run_id: str | None
    severity: str | None
    status: str | None
    message: str | None

    @property
    def can_acknowledge(self) -> bool:
        """Solo las alertas abiertas pueden confirmarse."""
        return self.status == "OPEN"


@dataclass(frozen=True)
class GroupIdentity:
    """Identidad del grupo asociada a las credenciales de servidor de MKD."""

    group_id: str | None
    code: str | None
    name: str | None
    company_name: str | None
    scopes: tuple[str, ...]
