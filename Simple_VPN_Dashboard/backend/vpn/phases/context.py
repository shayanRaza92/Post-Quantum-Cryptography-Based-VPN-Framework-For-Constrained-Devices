"""Per-session context passed to every phase module: who the session is, and where events go."""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Optional, Tuple

from vpn.core.events import Event, EventBus, Phase
from vpn.core.registry import Suite


def new_session_id() -> str:
    return secrets.token_hex(6)                  # 12 hex characters, e.g. "3f9a0c41d2e8"


@dataclass
class SessionContext:
    session_id: str
    peer: Tuple[str, int]
    suite: Suite
    bus: EventBus
    device: Optional[str] = None                 # known once MSG 1 has been parsed
    started: float = field(default_factory=time.monotonic)

    @property
    def peer_text(self) -> str:
        return f"{self.peer[0]}:{self.peer[1]}"

    def emit(self, phase: Phase, message: str, **fields) -> Event:
        return self.bus.emit(phase, message, device=self.device, session_id=self.session_id, **fields)


class Stopwatch:
    """with Stopwatch() as t: ...   then t.ms (also readable while running)."""

    def __enter__(self):
        self._start = time.perf_counter()
        self._end = None
        return self

    def __exit__(self, *exc):
        self._end = time.perf_counter()
        return False

    @property
    def ms(self) -> float:
        end = self._end if self._end is not None else time.perf_counter()
        return (end - self._start) * 1000.0
