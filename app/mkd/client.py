"""Cliente de MKD Fintech. Solo se ejecuta en el servidor con las credenciales del grupo.
Los mensajes de error para el usuario son genéricos: nunca incluyen cuerpos de respuesta, tokens ni trazas."""
import asyncio
import time

import httpx


class MKDError(Exception):
    def __init__(self, user_message: str, status: int | None = None):
        super().__init__(user_message)
        self.user_message, self.status = user_message, status


class MKDUnavailable(MKDError):
    pass


class MKDAuthError(MKDError):
    pass


class MKDRejected(MKDError):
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
    if not r.content:
        return {}
    try:
        return r.json()
    except ValueError:
        raise MKDError("Respuesta inesperada de MKD Fintech.", r.status_code)


def _items(data) -> list:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("items", "data", "results", "cards", "transactions", "alerts"):
            if isinstance(data.get(key), list):
                return data[key]
    raise MKDError("Respuesta inesperada de MKD Fintech.")


class MKDClient:
    def __init__(self, settings, transport=None):
        self._s = settings
        self._http = httpx.AsyncClient(
            base_url=settings.mkd_base_url.rstrip("/"), timeout=settings.http_timeout,
            verify=settings.mkd_ca_bundle or True, transport=transport, headers={"Accept": "application/json"})
        self._token, self._exp, self._lock = None, 0.0, asyncio.Lock()

    async def aclose(self):
        await self._http.aclose()

    async def _get_token(self, force: bool = False) -> str:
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
    async def list_cards(self) -> list:
        return _items(await self._request("GET", "/cards"))

    async def get_card(self, card_id: str) -> dict:
        return await self._request("GET", f"/cards/{card_id}")

    async def list_transactions(self, **params) -> list:
        return _items(await self._request("GET", "/transactions", params=params))

    async def list_alerts(self, **params) -> list:
        return _items(await self._request("GET", "/alerts", params=params))

    # --- gestión ---
    async def create_virtual(self, payload: dict) -> dict:
        return await self._request("POST", "/cards/virtual", json=payload)

    async def revoke(self, card_id: str) -> dict:
        return await self._request("POST", f"/cards/{card_id}/revoke")

    async def unblock(self, card_id: str, reason: str) -> dict:
        return await self._request("POST", f"/cards/{card_id}/unblock-requests", json={"reason": reason})

    async def block(self, card_id: str) -> dict:
        if not self._s.mkd_block_path:
            raise MKDRejected("La API de MKD Fintech entregada no ofrece una operación de bloqueo configurada.")
        return await self._request("POST", self._s.mkd_block_path.format(id=card_id))
