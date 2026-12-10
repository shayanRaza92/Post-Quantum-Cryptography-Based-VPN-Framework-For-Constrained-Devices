"""
The dashboard's SQLite database (<data dir>/dashboard.db, mode 0600, git-ignored):
  events          every event of the bus (no key material: events are validated when created)
  audit           admin actions (who, when, what, board, fingerprint)
  admin           the admin password hash (scrypt)
  auth_sessions   login sessions (only a SHA-256 of the session token is stored)
  login_failures  failed logins per IP (rate limit)
  blocklist       blocked devices (key revocation from the dashboard)
Benchmark runs are kept as files by vpn.benchmark.store.
"""
from __future__ import annotations

import json
import os
import queue
import sqlite3
import threading
from pathlib import Path
from typing import Iterable, List, Optional

from .config import data_dir
from .events import DIAGRAM_PHASE_NUMBER, Event, EventBus, Level, Phase

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, phase TEXT NOT NULL, level TEXT NOT NULL, status TEXT NOT NULL,
  device TEXT, session_id TEXT, algorithm TEXT, duration_ms REAL, bytes INTEGER, message TEXT NOT NULL,
  details TEXT NOT NULL, raw TEXT);
CREATE INDEX IF NOT EXISTS events_phase ON events(phase, id);
CREATE INDEX IF NOT EXISTS events_device ON events(device, id);
CREATE INDEX IF NOT EXISTS events_session ON events(session_id, id);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  device TEXT, ok INTEGER NOT NULL, message TEXT NOT NULL, details TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS admin (
  id INTEGER PRIMARY KEY CHECK (id = 1), password_hash TEXT NOT NULL, created REAL NOT NULL, changed REAL NOT NULL);
CREATE TABLE IF NOT EXISTS auth_sessions (
  token_hash TEXT PRIMARY KEY, csrf TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL,
  last_seen REAL NOT NULL, ip TEXT, user_agent TEXT);
CREATE TABLE IF NOT EXISTS login_failures (ip TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS blocklist (
  device_id TEXT PRIMARY KEY, blocked_at REAL NOT NULL, actor TEXT NOT NULL, reason TEXT);
"""
MAX_EVENTS = 200_000


class Database:
    def __init__(self, path: Optional[Path] = None):
        self.path = Path(path or data_dir() / "dashboard.db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new = not self.path.exists()
        if new:
            os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
        os.chmod(self.path, 0o600)
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(SCHEMA)

    def execute(self, sql: str, params: Iterable = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, tuple(params))

    def executemany(self, sql: str, rows: List[tuple]) -> None:
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                self._conn.executemany(sql, rows)
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def query(self, sql: str, params: Iterable = ()) -> List[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, tuple(params)).fetchall()]

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ events
    def max_event_id(self) -> int:
        return self.query("SELECT COALESCE(MAX(id), 0) AS m FROM events")[0]["m"]

    def query_events(self, *, limit: int = 200, phase: Optional[List[str]] = None, device: Optional[str] = None,
                     session_id: Optional[str] = None, algorithm: Optional[str] = None,
                     min_level: Optional[str] = None, text: Optional[str] = None,
                     after_id: Optional[int] = None, before_id: Optional[int] = None) -> List[dict]:
        where, params = [], []
        if phase:
            where.append(f"phase IN ({','.join('?' * len(phase))})")
            params += list(phase)
        for col, val in (("device", device), ("session_id", session_id), ("algorithm", algorithm)):
            if val:
                where.append(f"{col} = ?")
                params.append(val)
        if min_level:
            allowed = [l.value for l in Level if l.rank >= Level(min_level).rank]
            where.append(f"level IN ({','.join('?' * len(allowed))})")
            params += allowed
        if text:
            where.append("(message LIKE ? ESCAPE '\\' OR raw LIKE ? ESCAPE '\\')")
            like = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            params += [like, like]
        if after_id is not None:
            where.append("id > ?")
            params.append(after_id)
        if before_id is not None:
            where.append("id < ?")
            params.append(before_id)
        sql = "SELECT * FROM events" + (" WHERE " + " AND ".join(where) if where else "")
        sql += " ORDER BY id DESC LIMIT ?"
        rows = self.query(sql, params + [max(1, min(int(limit), 5000))])
        rows.reverse()
        for r in rows:
            r["details"] = json.loads(r["details"])
            r["diagram_phase"] = DIAGRAM_PHASE_NUMBER.get(Phase(r["phase"]))     # same shape as live events
        return rows


class EventRecorder:
    """Writes every bus event to the database from a background thread (publishers never wait for disk)."""

    def __init__(self, bus: EventBus, db: Database):
        self.db = db
        self._q: "queue.Queue[Optional[Event]]" = queue.Queue(maxsize=50_000)
        self._unsubscribe = bus.subscribe(self._on_event)
        self._thread = threading.Thread(target=self._run, daemon=True, name="event-recorder")
        self._written = 0
        self._thread.start()

    def _on_event(self, event: Event) -> None:
        try:
            self._q.put_nowait(event)
        except queue.Full:
            pass                                    # never block the gateway; the bus still has it in memory

    def _run(self) -> None:
        stop = False
        while not stop:
            batch = [self._q.get()]
            while len(batch) < 500:
                try:
                    batch.append(self._q.get(timeout=0.05))
                except queue.Empty:
                    break
            if None in batch:
                stop = True
                batch = [e for e in batch if e is not None]
            if batch:
                self._write(batch)

    def _write(self, events: List[Event]) -> None:
        rows = []
        for e in events:
            d = e.to_dict()
            rows.append((d["id"], d["ts"], d["phase"], d["level"], d["status"], d["device"], d["session_id"],
                         d["algorithm"], d["duration_ms"], d["bytes"], d["message"], json.dumps(d["details"]), d["raw"]))
        try:
            self.db.executemany("INSERT OR REPLACE INTO events (id, ts, phase, level, status, device, session_id, "
                                "algorithm, duration_ms, bytes, message, details, raw) VALUES "
                                "(?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        except sqlite3.Error:
            return
        self._written += len(rows)
        if self._written > 10_000:
            self._written = 0
            self.db.execute("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?", (MAX_EVENTS,))

    def flush(self, timeout: float = 5.0) -> None:
        """Waits until everything published so far is written (tests, shutdown)."""
        import time
        end = time.monotonic() + timeout
        while not self._q.empty() and time.monotonic() < end:
            time.sleep(0.02)
        time.sleep(0.1)

    def close(self) -> None:
        self._unsubscribe()
        self._q.put(None)
        self._thread.join(5)
