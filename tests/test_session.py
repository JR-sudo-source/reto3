"""Pruebas de vencimiento, migración y cierre de las sesiones SQLite."""
import json
import sqlite3
import time

from app.security.session import SessionStore


def test_session_expira_por_inactividad_y_absoluta(tmp_path):
    """Una sesión vence por inactividad o al superar su duración máxima."""
    db = str(tmp_path / "sess.sqlite3")
    store = SessionStore(db, idle_minutes=1, max_hours=1)
    s_idle = store.create({"user": {"username": "ana", "sub": "u1"}})
    s_max = store.create({"user": {"username": "luis", "sub": "u2"}})

    now = time.time()
    store._db.execute("UPDATE sessions SET last_seen=? WHERE id=?", (now - 120, s_idle.sid))
    store._db.execute("UPDATE sessions SET created=? WHERE id=?", (now - 4000, s_max.sid))

    assert store.get(s_idle.sid) is None
    assert store.get(s_max.sid) is None


def test_session_migra_tabla_antigua_y_borra_por_kc(tmp_path):
    """La base antigua se actualiza y Keycloak puede cerrar una sesión por su ID."""
    db = str(tmp_path / "legacy.sqlite3")
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY, data TEXT NOT NULL, created REAL NOT NULL, last_seen REAL NOT NULL)")
    conn.execute("INSERT INTO sessions VALUES (?,?,?,?)", ("legacy_sid_123456789012345", json.dumps({"user": {"sub": "u1"}}), time.time(), time.time()))
    conn.commit()
    conn.close()

    store = SessionStore(db, 15, 8)
    s = store.create({"user": {"username": "ana", "sub": "u1"}, "kc_sid": "kc-1"})
    assert store.delete_by_kc("kc-1", "u1") == 1
    assert store.get(s.sid) is None
    assert store.ping() is True
