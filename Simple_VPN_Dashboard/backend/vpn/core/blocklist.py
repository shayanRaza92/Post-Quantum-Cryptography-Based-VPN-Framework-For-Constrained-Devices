"""Blocked devices (key revocation from the dashboard). A blocked device is refused at MSG 1 and a live
tunnel is closed at once (and by the gateway's revocation check). The allowlist files are not changed."""
from __future__ import annotations

import time
from typing import List, Optional

from .db import Database


class BlockList:
    def __init__(self, db: Database):
        self.db = db
        self._cache: Optional[set] = None

    def _load(self) -> set:
        if self._cache is None:
            self._cache = {r["device_id"] for r in self.db.query("SELECT device_id FROM blocklist")}
        return self._cache

    def is_blocked(self, device_id: str) -> bool:
        return device_id in self._load()

    def block(self, device_id: str, actor: str, reason: str = "") -> None:
        self.db.execute("INSERT OR REPLACE INTO blocklist (device_id, blocked_at, actor, reason) VALUES (?,?,?,?)",
                        (device_id, time.time(), actor, reason[:200]))
        self._cache = None

    def unblock(self, device_id: str) -> bool:
        cur = self.db.execute("DELETE FROM blocklist WHERE device_id = ?", (device_id,))
        self._cache = None
        return cur.rowcount > 0

    def entries(self) -> List[dict]:
        return self.db.query("SELECT * FROM blocklist ORDER BY device_id")
