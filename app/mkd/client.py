"""Cliente de MKD Fintech. Solo se ejecuta en el servidor con las credenciales del grupo.
Los mensajes de error para el usuario son genéricos: nunca incluyen cuerpos de respuesta, tokens ni trazas."""
import asyncio
import time

import httpx

from . import schemas as sc
from .models import Alert, Card, GroupIdentity, Transaction


class MKDError(Exception):
    """Error general del servicio MKD con un mensaje seguro para mostrar al usuario."""

    def __init__(self, user_message: str, status: int | None = None):
        super().__init__(user_message)
        self.user_message, self.status = user_message, status


class MKDUnavailable(MKDError):
    """Indica que el servicio MKD no está disponible o no respondió a tiempo."""

    pass


class MKDAuthError(MKDError):
    """Indica que las credenciales de servidor no fueron aceptadas por MKD."""

    pass


class MKDRejected(MKDError):
    """Indica que MKD recibió la petición, pero la rechazó por sus reglas."""

    pass


REJECT = {
    400: "El banco no ha aceptado la petición.",
    403: "Las credenciales de la aplicación no tienen permiso para esta operación en MKD Fintech.",
    404: "El banco no encuentra el recurso o la operación no aplica a él.",
    409: "El banco ha rechazado la operación por el estado de la tarjeta, sus límites o sus reglas de negocio.",
    422: "El banco ha rechazado los datos enviados.",
    429: "Demasiadas peticiones al banco. Espera unos segundos y vuelve a intentarlo.",
}


def _json(r: httpx.Response):
    """Convierte la respuesta a JSON; avisa si el servicio devolvió datos inesperados."""
    if not r.content:
        return {}
    try:
        return r.json()
    except ValueError:
        raise MKDError("Respuesta inesperada de MKD Fintech.", r.status_code)


def _items(data) -> list:
    """Extrae una lista aunque distintas versiones de la API usen envoltorios diferentes."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("items", "data", "results", "cards", "transactions", "alerts"):
            if isinstance(data.get(key), list):
                return data[key]
    raise MKDError("Respuesta inesperada de MKD Fintech.")


class MKDClient:
    """Cliente servidor-a-servidor: guarda credenciales y token fuera del navegador."""

    def __init__(self, settings, transport=None):
        self._s = settings
        self._http = httpx.AsyncClient(
            base_url=settings.mkd_base_url.rstrip("/"), timeout=settings.http_timeout,
            verify=settings.mkd_ca_bundle or True, transport=transport, headers={"Accept": "application/json"})
        self._token, self._exp, self._lock = None, 0.0, asyncio.Lock()

    async def aclose(self):
        """Cierra la conexión HTTP cuando se apaga la aplicación."""
        await self._http.aclose()

    async def _get_token(self, force: bool = False) -> str:
        """Obtiene o renueva el token de MKD; el candado evita renovaciones simultáneas."""
        async with self._lock:
            if not force and self._token and time.time() < self._exp - 30:
                return self._token
            try:
                r = await self._http.post("/auth/token", json={
                    "client_id": self._s.mkd_client_id,
                    "client_secret": self._s.mkd_client_secret.get_secret_value()})
            except httpx.HTTPError:
                raise MKDUnavailable("No se puede conectar con MKD Fintech.")
            if r.status_code in (401, 403, 422):
                raise MKDAuthError("La aplicación no ha podido autenticarse en MKD Fintech. Avisa al administrador.",
                                   r.status_code)
            if r.status_code != 200:
                raise MKDUnavailable("MKD Fintech no está disponible en este momento.", r.status_code)
            body = _json(r)
            token = body.get("access_token") or body.get("token")
            if not token:
                raise MKDAuthError("La aplicación no ha podido autenticarse en MKD Fintech. Avisa al administrador.")
            self._token = token
            self._exp = time.time() + float(body.get("expires_in") or 300)
            return token

    async def _request(self, method: str, path: str, *, json=None, params=None):
        """Envía una petición autenticada y convierte fallos técnicos en errores entendibles."""
        for attempt in (0, 1):
            token = await self._get_token(force=attempt == 1)
            try:
                r = await self._http.request(method, path, json=json, params=params,
                                             headers={"Authorization": f"Bearer {token}"})
            except httpx.HTTPError:
                raise MKDUnavailable("No se puede conectar con MKD Fintech. Comprueba la conexión y reintenta.")
            if r.status_code == 401 and attempt == 0:
                continue  # token caducado: se renueva una vez (la petición 401 no se procesó)
            break
        if r.status_code == 401:
            raise MKDAuthError("La aplicación no ha podido autenticarse en MKD Fintech. Avisa al administrador.", 401)
        if r.status_code >= 500:
            raise MKDUnavailable("MKD Fintech no está disponible en este momento.", r.status_code)
        if r.status_code >= 400:
            raise MKDRejected(REJECT.get(r.status_code, "El banco ha rechazado la petición."), r.status_code)
        return _json(r)

    # --- lectura ---
    async def get_group_identity(self) -> GroupIdentity:
        """Lee el grupo y los permisos asociados a las credenciales de MKD configuradas."""
        return sc.view_group_identity(await self._request("GET", "/auth/me"))

    async def list_cards(self) -> list[Card]:
        """Lee las tarjetas del grupo y convierte cada respuesta en un objeto Card."""
        return [sc.view_card(card) for card in _items(await self._request("GET", "/cards"))]

    async def get_card(self, card_id: str) -> Card:
        """Vuelve a consultar una tarjeta y la devuelve como un objeto Card."""
        return sc.view_card(await self._request("GET", f"/cards/{card_id}"))

    async def list_transactions(self, **params) -> list[Transaction]:
        """Lee movimientos y convierte cada respuesta en un objeto Transaction."""
        return [sc.view_tx(tx) for tx in _items(await self._request("GET", "/transactions", params=params))]

    async def get_transaction(self, transaction_id: str) -> Transaction:
        """Lee y convierte el detalle de un movimiento."""
        return sc.view_tx(await self._request("GET", f"/transactions/{transaction_id}"))

    async def list_alerts(self, **params) -> list[Alert]:
        """Lee alertas y convierte cada respuesta en un objeto Alert."""
        return [sc.view_alert(alert) for alert in _items(await self._request("GET", "/alerts", params=params))]

    async def get_alert(self, alert_id: str) -> Alert:
        """Lee y convierte el detalle de una alerta."""
        return sc.view_alert(await self._request("GET", f"/alerts/{alert_id}"))

    # --- gestión ---
    async def create_virtual(self, payload: dict) -> Card:
        """Solicita una tarjeta virtual y devuelve la tarjeta creada como objeto."""
        return sc.view_card(await self._request("POST", "/cards/virtual", json=payload))

    async def authorize_transaction(self, card_id: str, payload: dict) -> Transaction:
        """Simula una compra y devuelve el movimiento creado como objeto."""
        return sc.view_tx(await self._request("POST", f"/cards/{card_id}/authorize", json=payload))

    async def revoke(self, card_id: str) -> Card:
        """Revoca una tarjeta virtual y devuelve su estado actualizado."""
        return sc.view_card(await self._request("POST", f"/cards/{card_id}/revoke"))

    async def unblock(self, card_id: str, reason: str) -> Alert:
        """Envía la solicitud de desbloqueo y devuelve la alerta que crea MKD."""
        return sc.view_alert(await self._request("POST", f"/cards/{card_id}/unblock-requests",
                                                 json={"reason": reason}))

    async def acknowledge_alert(self, alert_id: str) -> Alert:
        """Confirma una alerta y devuelve su estado actualizado."""
        return sc.view_alert(await self._request("POST", f"/alerts/{alert_id}/acknowledge"))
