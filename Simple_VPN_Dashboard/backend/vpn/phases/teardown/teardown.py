from __future__ import annotations

import socket
import time
from enum import Enum
from typing import Callable, Optional, Tuple

from vpn.core.config import GatewaySettings
from vpn.core.events import Level, Phase, Status

from ..context import SessionContext


class CloseReason(str, Enum):
    HANDSHAKE_FAILED = "handshake_failed"      # rejected or incomplete handshake
    PEER_CLOSED = "peer_closed"                # the ESP32 closed the TCP connection
    IDLE_TIMEOUT = "idle_timeout"              # nothing received for tunnel_idle_timeout
    KEY_EXPIRED = "key_expired"                # one key used longer than rekey_max_seconds
    REVOKED = "revoked"                        # removed from (or re-keyed in) the allowlist
    BLOCKED = "blocked"                        # blocked from the dashboard
    TUNNEL_ERROR = "tunnel_error"              # tampered / replayed / malformed frame, rekey refused, policy
    REPLACED = "replaced"                      # a newer session of the same device took over
    ADMIN_DISCONNECT = "admin_disconnect"      # disconnected from the dashboard
    GATEWAY_STOPPED = "gateway_stopped"        # gateway stopped or restarted (e.g. pair switch)
    CONNECTION_ERROR = "connection_error"      # socket error (reset, broken pipe, ...)


DESCRIPTIONS = {
    CloseReason.HANDSHAKE_FAILED: "handshake failed",
    CloseReason.PEER_CLOSED: "connection closed by the device",
    CloseReason.IDLE_TIMEOUT: "idle timeout",
    CloseReason.KEY_EXPIRED: "key too old (device did not rekey)",
    CloseReason.REVOKED: "device key revoked",
    CloseReason.BLOCKED: "device blocked",
    CloseReason.TUNNEL_ERROR: "tunnel error",
    CloseReason.REPLACED: "replaced by a newer session of the same device",
    CloseReason.ADMIN_DISCONNECT: "disconnected by the admin",
    CloseReason.GATEWAY_STOPPED: "gateway stopped",
    CloseReason.CONNECTION_ERROR: "connection error",
}
_EXPECTED = {CloseReason.PEER_CLOSED, CloseReason.REPLACED, CloseReason.ADMIN_DISCONNECT, CloseReason.GATEWAY_STOPPED}


class TunnelWatchdog:
    """The checks run before every read in the tunnel loop, in the original order."""

    def __init__(self, settings: GatewaySettings, registration_check: Callable[[], Optional[CloseReason]],
                 clock: Callable[[], float] = time.monotonic):
        self._settings = settings
        self._registration_check = registration_check
        self._clock = clock
        self.last_rx = self.last_check = clock()

    def received(self) -> None:
        self.last_rx = self._clock()

    def check(self, key_age: float) -> Optional[Tuple[CloseReason, str]]:
        s, now = self._settings, self._clock()
        if now - self.last_check >= s.allowlist_recheck_interval:
            self.last_check = now
            reason = self._registration_check()
            if reason is not None:
                return reason, DESCRIPTIONS[reason]
        if key_age > s.rekey_max_seconds:
            return CloseReason.KEY_EXPIRED, f"key older than {int(s.rekey_max_seconds)} s without a rekey"
        idle = s.idle_timeout()
        if now - self.last_rx >= idle:
            return CloseReason.IDLE_TIMEOUT, f"nothing received for {int(idle)} s"
        return None


def report_closed(ctx: SessionContext, reason: CloseReason, detail: Optional[str] = None,
                  totals: Optional[dict] = None) -> None:
    text = DESCRIPTIONS[reason] + (f": {detail}" if detail and detail != DESCRIPTIONS[reason] else "")
    ctx.emit(Phase.TEARDOWN, f"Session closed ({text})",
             level=Level.INFO if reason in _EXPECTED else Level.WARNING,
             status=Status.INFO if reason in _EXPECTED else Status.FAIL,
             duration_ms=(time.monotonic() - ctx.started) * 1000.0,
             details=dict(totals or {}, reason=reason.value, detail=detail or DESCRIPTIONS[reason]))


def interrupt_socket(sock: socket.socket) -> None:
    """Wakes a thread blocked in recv() on this socket (used to close a session from another thread)."""
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def close_socket(sock: socket.socket) -> None:
    try:
        sock.close()
    except OSError:
        pass
