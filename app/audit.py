"""Registro de auditoría en JSON lines: accesos denegados y operaciones de gestión.
Nunca se registran tokens, secretos ni números de tarjeta."""
import json
import logging
import os
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

_logger = logging.getLogger("audit")
_FORBIDDEN_KEYS = {"token", "secret", "password", "pan", "number", "cvv", "authorization", "id_token"}


def setup(path: str) -> None:
    """Prepara el archivo rotativo donde se registran eventos de seguridad."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    handler = RotatingFileHandler(path, maxBytes=5_000_000, backupCount=5, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    _logger.handlers[:] = [handler]
    _logger.setLevel(logging.INFO)
    _logger.propagate = False
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def event(kind: str, user: str | None = None, action: str | None = None, result: str | None = None, **extra) -> None:
    """Guarda un evento útil para investigar incidencias, filtrando campos sensibles."""
    record = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": kind,
        "user": user,
        "action": action,
        "result": result,
    }
    record.update({k: v for k, v in extra.items() if k.lower() not in _FORBIDDEN_KEYS})
    _logger.info(json.dumps(record, ensure_ascii=False))
