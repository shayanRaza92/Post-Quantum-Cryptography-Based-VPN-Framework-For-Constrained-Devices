"""Live tunnels, one per device ID (refactored from laptop_server/session_registry.py).
A newer authenticated session of the same device replaces (closes) the older one."""
from __future__ import annotations

import threading
from typing import TYPE_CHECKING, Dict, List, Optional

from vpn.phases.teardown import CloseReason

if TYPE_CHECKING:
    from .session import GatewaySession


class SessionRegistry:
    def __init__(self):
        self._lock = threading.Lock()
        self._sessions: Dict[str, "GatewaySession"] = {}

    def register(self, device_id: str, session: "GatewaySession") -> Optional["GatewaySession"]:
        """Adds a freshly authenticated session; returns (and terminates) the one it replaces."""
        with self._lock:
            old = self._sessions.get(device_id)
            self._sessions[device_id] = session
        if old is not None and old is not session:
            old.terminate(CloseReason.REPLACED, f"replaced by a newer session from {session.ctx.peer_text}")
            return old
        return None

    def unregister(self, device_id: str, session: "GatewaySession") -> None:
        """Removes the entry only if it still belongs to this session (it may have been replaced)."""
        with self._lock:
            if self._sessions.get(device_id) is session:
                del self._sessions[device_id]

    def get(self, device_id: str) -> Optional["GatewaySession"]:
        with self._lock:
            return self._sessions.get(device_id)

    def all(self) -> List["GatewaySession"]:
        with self._lock:
            return [self._sessions[k] for k in sorted(self._sessions)]

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)
