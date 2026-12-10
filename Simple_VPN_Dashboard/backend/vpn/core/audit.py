"""
Audit log of admin actions (who, when, what, on which board, which key fingerprint), stored in the
dashboard database (append-only from the application's side) and published as an AUDIT event.
Entries never contain key material: the details are validated by the same rules as events.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import List, Optional

from .db import Database
from .events import Event, EventBus, Phase, Status


class AuditLog:
    def __init__(self, bus: Optional[EventBus] = None, path: Optional[Path] = None, db: Optional[Database] = None):
        self.db = db or Database(path)
        self.path = self.db.path
        self._bus = bus

    def record(self, actor: str, action: str, message: str, *, device: Optional[str] = None,
               details: Optional[dict] = None, ok: bool = True) -> dict:
        # Building the Event first applies the no-secrets validation to everything we store
        event = Event(phase=Phase.AUDIT, message=message, device=device, status=Status.OK if ok else Status.FAIL,
                      details=dict(details or {}, actor=actor, action=action))
        stored = {k: v for k, v in event.details.items() if k not in ("actor", "action")}
        entry = {"ts": time.time(), "actor": actor, "action": action, "device": device, "ok": ok,
                 "message": message, "details": stored}
        cur = self.db.execute("INSERT INTO audit (ts, actor, action, device, ok, message, details) VALUES "
                              "(?,?,?,?,?,?,?)", (entry["ts"], actor, action, device, int(ok), message,
                                                  json.dumps(stored, sort_keys=True)))
        entry["id"] = cur.lastrowid
        if self._bus is not None:
            self._bus.publish(event)
        return entry

    def entries(self, limit: int = 500, action: Optional[str] = None, device: Optional[str] = None) -> List[dict]:
        where, params = [], []
        if action:
            where.append("action = ?")
            params.append(action)
        if device:
            where.append("device = ?")
            params.append(device)
        rows = self.db.query("SELECT * FROM audit" + (" WHERE " + " AND ".join(where) if where else "")
                             + " ORDER BY id DESC LIMIT ?", params + [max(1, min(limit, 10_000))])
        rows.reverse()
        for r in rows:
            r["ok"] = bool(r["ok"])
            r["details"] = json.loads(r["details"])
        return rows
