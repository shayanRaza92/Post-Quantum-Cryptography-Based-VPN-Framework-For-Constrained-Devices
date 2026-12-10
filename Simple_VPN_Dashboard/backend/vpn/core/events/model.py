"""
The structured event: one thing that happened in the VPN, a benchmark, a board or the dashboard.

Every phase module reports what it does as Events on the event bus. The bus keeps them for the
Logs & Events page and streams them to the dashboard over WebSocket.

Security rule (enforced here, not just documented): an Event can never carry key material.
  * bytes-like values anywhere in an event are refused. Use vpn.core.fingerprint.fingerprint().
  * long hex strings (48+ hex digits in a row, e.g. a hex-encoded key or hash) are refused too.
    Fingerprints are grouped with ':' and never contain such a run.
"""
from __future__ import annotations

import dataclasses
import json
import math
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping, Optional


class Phase(str, Enum):
    """Where an event comes from. The first eight are the phases of the sequence diagram."""
    CONNECTION = "connection"                      # phase 0: TCP accept, rate limits, handshake slots
    AUTHENTICATION = "authentication"              # phase 1: registered-key lookup, signatures
    KEY_EXCHANGE = "key_exchange"                  # phase 1: X25519 / ML-KEM-512, HKDF
    HANDSHAKE = "handshake"                        # phase 1: MSG 1-4 on the wire, key confirmation
    SECURITY_ASSOCIATION = "security_association"  # phase 2: SA bound to the handshake
    DATA_TUNNEL = "data_tunnel"                    # phase 3: AES-256-GCM frames
    REKEYING = "rekeying"                          # phase 4: in-tunnel rekey
    TEARDOWN = "teardown"                          # phase 5: closing a session
    GATEWAY = "gateway"                            # gateway start / stop / restart
    DEVICES = "devices"                            # board detection, flashing, provisioning, block list
    BOARD = "board"                                # serial output from an ESP32
    BENCHMARK = "benchmark"                        # benchmark runs
    CONFIG = "config"                              # configuration changes
    AUDIT = "audit"                                # admin actions


# Sequence-diagram phase number of each protocol phase (for the Session Timeline)
DIAGRAM_PHASE_NUMBER = {
    Phase.CONNECTION: 0,
    Phase.AUTHENTICATION: 1, Phase.KEY_EXCHANGE: 1, Phase.HANDSHAKE: 1,
    Phase.SECURITY_ASSOCIATION: 2,
    Phase.DATA_TUNNEL: 3,
    Phase.REKEYING: 4,
    Phase.TEARDOWN: 5,
}


class Level(str, Enum):
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"

    @property
    def rank(self) -> int:
        return _LEVEL_RANK[self]


_LEVEL_RANK = {Level.DEBUG: 10, Level.INFO: 20, Level.WARNING: 30, Level.ERROR: 40}


class Status(str, Enum):
    OK = "ok"        # a step succeeded (e.g. signature verified)
    FAIL = "fail"    # a step failed (e.g. signature rejected, tag mismatch)
    INFO = "info"    # no pass/fail meaning (e.g. "gateway listening")


class SecretLeakError(TypeError):
    """Raised when an event would carry raw key material."""


_LONG_HEX = re.compile(r"[0-9a-fA-F]{48,}")
_MAX_MESSAGE = 500
_MAX_RAW = 20_000
_MAX_DEPTH = 6


def _check_text(text: str, where: str) -> None:
    if _LONG_HEX.search(text):
        raise SecretLeakError(f"{where} contains a long hex string (key or hash?). Use fingerprint() instead.")


def _clean(value: Any, where: str, depth: int = 0) -> Any:
    """Validates details recursively: JSON-safe values only, no bytes, no long hex strings."""
    if depth > _MAX_DEPTH:
        raise ValueError(f"{where} is nested too deeply")
    if isinstance(value, (bytes, bytearray, memoryview)):
        raise SecretLeakError(f"{where} is raw bytes. Events never carry key material: use fingerprint().")
    if isinstance(value, Enum):
        return value.value
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        _check_text(value, where)
        return value
    if isinstance(value, Mapping):
        out = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"{where}: keys must be strings")
            out[k] = _clean(v, f"{where}.{k}", depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_clean(v, f"{where}[{i}]", depth + 1) for i, v in enumerate(value)]
    raise TypeError(f"{where}: unsupported type {type(value).__name__}")


@dataclass(frozen=True)
class Event:
    phase: Phase
    message: str                        # one short human-readable line
    level: Level = Level.INFO
    status: Status = Status.INFO
    device: Optional[str] = None        # device ID, e.g. "esp32-01"
    session_id: Optional[str] = None
    algorithm: Optional[str] = None     # algorithm (or suite) involved, e.g. "ML-KEM-512"
    duration_ms: Optional[float] = None
    bytes: Optional[int] = None         # bytes on the wire for this step
    details: Mapping[str, Any] = field(default_factory=dict)
    raw: Optional[str] = None           # raw output, shown only behind the "expand" toggle
    ts: float = field(default_factory=time.time)
    id: int = 0                         # assigned by the event bus

    def __post_init__(self):
        set_ = object.__setattr__
        set_(self, "phase", Phase(self.phase))
        set_(self, "level", Level(self.level))
        set_(self, "status", Status(self.status))
        if not isinstance(self.message, str) or not self.message:
            raise ValueError("message must be a non-empty string")
        if len(self.message) > _MAX_MESSAGE:
            set_(self, "message", self.message[:_MAX_MESSAGE - 1] + "…")
        _check_text(self.message, "message")
        for name in ("device", "session_id", "algorithm"):
            v = getattr(self, name)
            if v is not None:
                if not isinstance(v, str):
                    raise TypeError(f"{name} must be a string")
                _check_text(v, name)
        if self.duration_ms is not None:
            set_(self, "duration_ms", float(self.duration_ms))
        if self.bytes is not None:
            if isinstance(self.bytes, bool) or not isinstance(self.bytes, int) or self.bytes < 0:
                raise TypeError("bytes must be a non-negative int (a size, never the data itself)")
        # Validated deep copy: the event cannot be changed later through the caller's dict
        set_(self, "details", _clean(dict(self.details), "details"))
        if self.raw is not None:
            if not isinstance(self.raw, str):
                raise SecretLeakError("raw must be text")
            raw = self.raw if len(self.raw) <= _MAX_RAW else self.raw[:_MAX_RAW] + "\n… (truncated)"
            _check_text(raw, "raw")
            set_(self, "raw", raw)

    @property
    def diagram_phase(self) -> Optional[int]:
        return DIAGRAM_PHASE_NUMBER.get(self.phase)

    def with_id(self, event_id: int) -> "Event":
        return dataclasses.replace(self, id=event_id)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "ts": self.ts,
            "time": datetime.fromtimestamp(self.ts, tz=timezone.utc).isoformat(timespec="milliseconds"),
            "phase": self.phase.value,
            "diagram_phase": self.diagram_phase,
            "level": self.level.value,
            "status": self.status.value,
            "device": self.device,
            "session_id": self.session_id,
            "algorithm": self.algorithm,
            "duration_ms": self.duration_ms,
            "bytes": self.bytes,
            "message": self.message,
            "details": json.loads(json.dumps(self.details)),
            "raw": self.raw,
        }
