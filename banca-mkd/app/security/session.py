"""Sesiones en servidor (SQLite). La cookie solo contiene un identificador aleatorio:
los tokens y datos de usuario nunca llegan al navegador."""
import json
import os
import re
import secrets
import sqlite3
import threading
import time

_SID_RE = re.compile(r"^[A-Za-z0-9_-]{20,80}$")


class Sess:
    def __init__(self, store: "SessionStore", sid: str, data: dict):
        self.store, self.sid, self.data = store, sid, data

    def save(self) -> None:
        self.store.save(self.sid, self.data)


class SessionStore:
    def __init__(self, path: str, idle_minutes: int, max_hours: int):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.idle, self.max_age = idle_minutes * 60, max_hours * 3600
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, data TEXT NOT NULL,"
            " created REAL NOT NULL, last_seen REAL NOT NULL)"
        )
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def create(self, data: dict | None = None) -> Sess:
        data = dict(data or {})
        data.setdefault("csrf", secrets.token_urlsafe(32))
        sid, now = secrets.token_urlsafe(32), time.time()
        with self._lock:
            self._db.execute("INSERT INTO sessions VALUES (?,?,?,?)", (sid, json.dumps(data), now, now))
        return Sess(self, sid, data)

    def get(self, sid: str | None) -> Sess | None:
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
        with self._lock:
            self._db.execute("UPDATE sessions SET data=? WHERE id=?", (json.dumps(data), sid))

    def delete(self, sid: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM sessions WHERE id=?", (sid,))

    def purge(self) -> None:
        now = time.time()
        with self._lock:
            self._db.execute("DELETE FROM sessions WHERE ? - created > ? OR ? - last_seen > ?",
                             (now, self.max_age, now, self.idle))
