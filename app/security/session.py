"""Sesiones privadas en SQLite: el navegador conserva solo un identificador aleatorio.
SQLite es una base de datos en un archivo; los tokens y datos no viajan en la cookie."""
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time

_SID_RE = re.compile(r"^[A-Za-z0-9_-]{20,80}$")


def _kc_cols(data: dict) -> tuple[str | None, str | None]:
    """Extrae los identificadores OIDC que permiten borrar sesiones desde Keycloak."""
    return data.get("kc_sid"), (data.get("user") or {}).get("sub")


class Sess:
    """Representa una sesión abierta y permite guardar sus cambios en SQLite."""

    def __init__(self, store: "SessionStore", sid: str, data: dict):
        self.store, self.sid, self.data = store, sid, data

    def save(self) -> None:
        self.store.save(self.sid, self.data)


class SessionStore:
    """Guarda sesiones y tokens en SQLite; la cookie del navegador solo lleva un ID aleatorio."""

    def __init__(self, path: str, idle_minutes: int, max_hours: int):
        if path != ":memory:":
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.idle, self.max_age = idle_minutes * 60, max_hours * 3600
        self._lock = threading.Lock()
        self._ops = 0
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        if path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=5000")
        # La primera definición crea la tabla; las columnas OIDC se agregan también a bases antiguas.
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, data TEXT NOT NULL,"
            " created REAL NOT NULL, last_seen REAL NOT NULL, kc_sid TEXT, user_sub TEXT)"
        )
        cols = {row[1] for row in self._db.execute("PRAGMA table_info(sessions)").fetchall()}
        for col in ("kc_sid", "user_sub"):
            if col not in cols:
                self._db.execute(f"ALTER TABLE sessions ADD COLUMN {col} TEXT")
        self._db.execute("CREATE INDEX IF NOT EXISTS idx_sessions_kc_sid ON sessions(kc_sid)")
        self._db.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user_sub ON sessions(user_sub)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS logout_jtis (jti TEXT PRIMARY KEY, seen_at REAL NOT NULL)"
        )
        if path != ":memory:":
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    def _purge_locked(self, now: float) -> None:
        """Borra sesiones vencidas y tokens de logout demasiado antiguos (requiere el candado)."""
        self._db.execute("DELETE FROM sessions WHERE ? - created > ? OR ? - last_seen > ?",
                         (now, self.max_age, now, self.idle))
        self._db.execute("DELETE FROM logout_jtis WHERE ? - seen_at > 900", (now,))

    def create(self, data: dict | None = None) -> Sess:
        """Crea una sesión con ID y token CSRF aleatorios."""
        data = dict(data or {})
        data.setdefault("csrf", secrets.token_urlsafe(32))
        sid, now = secrets.token_urlsafe(32), time.time()
        kc_sid, user_sub = _kc_cols(data)
        with self._lock:
            self._ops += 1
            # La limpieza periódica evita que sesiones vencidas se acumulen indefinidamente.
            if self._ops % 50 == 0:
                self._purge_locked(now)
            self._db.execute(
                "INSERT INTO sessions (id, data, created, last_seen, kc_sid, user_sub) VALUES (?,?,?,?,?,?)",
                (sid, json.dumps(data), now, now, kc_sid, user_sub),
            )
        return Sess(self, sid, data)

    def get(self, sid: str | None) -> Sess | None:
        """Recupera una sesión válida y actualiza su hora de actividad."""
        if not sid or not _SID_RE.match(sid):
            return None
        now = time.time()
        with self._lock:
            row = self._db.execute("SELECT data, created, last_seen FROM sessions WHERE id=?", (sid,)).fetchone()
            if not row:
                return None
            data, created, last_seen = row
            if now - created > self.max_age or now - last_seen > self.idle:
                self._db.execute("DELETE FROM sessions WHERE id=?", (sid,))
                return None
            self._db.execute("UPDATE sessions SET last_seen=? WHERE id=?", (now, sid))
        return Sess(self, sid, json.loads(data))

    def save(self, sid: str, data: dict) -> None:
        """Persiste los datos de sesión y mantiene actualizados los identificadores OIDC."""
        kc_sid, user_sub = _kc_cols(data)
        with self._lock:
            self._db.execute(
                "UPDATE sessions SET data=?, kc_sid=?, user_sub=? WHERE id=?",
                (json.dumps(data), kc_sid, user_sub, sid),
            )

    def consume_nonce(self, sid: str, key: str, nonce: str) -> bool:
        """Consume atómicamente un nonce de un solo uso para evitar envíos duplicados."""
        if not nonce:
            return False
        with self._lock:
            row = self._db.execute("SELECT data FROM sessions WHERE id=?", (sid,)).fetchone()
            if not row:
                return False
            data = json.loads(row[0])
            nonces = data.get("nonces")
            if not isinstance(nonces, dict):
                return False
            expected = nonces.pop(key, None)
            if not expected or not hmac.compare_digest(nonce.encode(), str(expected).encode()):
                return False
            self._db.execute("UPDATE sessions SET data=? WHERE id=?", (json.dumps(data), sid))
        return True

    def delete(self, sid: str) -> None:
        """Cierra una sesión local concreta."""
        with self._lock:
            self._db.execute("DELETE FROM sessions WHERE id=?", (sid,))

    def delete_by_kc(self, sid: str | None, sub: str | None) -> int:
        """Cierre iniciado por Keycloak: borra las sesiones locales de ese sid (o de ese sub si no hay sid)."""
        with self._lock:
            if sid:
                cur = self._db.execute("DELETE FROM sessions WHERE kc_sid=?", (sid,))
                return cur.rowcount
            if sub:
                cur = self._db.execute("DELETE FROM sessions WHERE user_sub=?", (sub,))
                return cur.rowcount
        return 0

    def record_jti(self, jti: str, now: float, ttl: int = 900) -> bool:
        """Registra un jti de logout_token; devuelve False si ya fue visto (anti-replay persistente)."""
        with self._lock:
            self._db.execute("DELETE FROM logout_jtis WHERE ? - seen_at > ?", (now, ttl))
            row = self._db.execute("SELECT 1 FROM logout_jtis WHERE jti=?", (jti,)).fetchone()
            if row:
                return False
            self._db.execute("INSERT INTO logout_jtis (jti, seen_at) VALUES (?,?)", (jti, now))
        return True

    def purge(self) -> None:
        """Elimina sesiones caducadas cuando se inicia la aplicación."""
        with self._lock:
            self._purge_locked(time.time())

    def ping(self) -> bool:
        """Comprueba que SQLite responde; se usa en la ruta de salud del servicio."""
        with self._lock:
            self._db.execute("SELECT 1").fetchone()
        return True
