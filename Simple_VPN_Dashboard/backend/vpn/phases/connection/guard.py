from __future__ import annotations

import socket
import threading
import time
from typing import Dict, List, Optional

from vpn.core.config import GatewaySettings
from vpn.core.events import EventBus, Level, Phase, Status


class HandshakeSlot:
    """One reserved handshake slot (global + per-IP). release() is idempotent, so it is safe to call
    from several cleanup paths without ever releasing a slot twice."""

    def __init__(self, guard: "ConnectionGuard", ip: str):
        self._guard = guard
        self._ip = ip
        self._released = False
        self._lock = threading.Lock()

    def release(self) -> None:
        with self._lock:
            if self._released:
                return
            self._released = True
        self._guard._release(self._ip)


class ConnectionGuard:
    """DoS limits applied to every accepted TCP connection before any cryptography runs."""

    def __init__(self, settings: GatewaySettings, bus: EventBus):
        self._settings = settings
        self._bus = bus
        self._lock = threading.Lock()
        self._ip_history: Dict[str, List[float]] = {}     # {ip: [timestamps]}
        self._ip_handshakes: Dict[str, int] = {}          # {ip: handshakes in progress}
        self._active = 0

    @property
    def active_handshakes(self) -> int:
        with self._lock:
            return self._active

    def admit(self, ip: str, port: int, session_id: Optional[str] = None) -> Optional[HandshakeSlot]:
        """A HandshakeSlot if the connection may start a handshake, otherwise None (an event says why)."""
        if self._is_rate_limited(ip):
            self._bus.emit(Phase.CONNECTION, f"Rate limit: dropped connection from {ip}", level=Level.WARNING,
                           session_id=session_id,
                           status=Status.FAIL, details={"ip": ip, "port": port, "reason": "rate_limit",
                                                        "limit": self._settings.rate_limit_max_per_ip,
                                                        "window_s": self._settings.rate_limit_window_sec})
            return None
        refused = self._try_acquire(ip)
        if refused:
            self._bus.emit(Phase.CONNECTION, f"Gateway busy: dropped connection from {ip} ({refused})",
                           level=Level.WARNING, status=Status.FAIL, session_id=session_id,
                           details={"ip": ip, "port": port, "reason": "busy", "limit": refused})
            return None
        return HandshakeSlot(self, ip)

    def _is_rate_limited(self, ip: str) -> bool:
        """Sliding-window rate limiter per remote IP address (same algorithm as server.py)."""
        now = time.monotonic()
        window = self._settings.rate_limit_window_sec
        with self._lock:
            for known_ip in list(self._ip_history):       # prune every IP so the dict cannot grow without bound
                kept = [t for t in self._ip_history[known_ip] if now - t < window]
                if kept:
                    self._ip_history[known_ip] = kept
                else:
                    del self._ip_history[known_ip]
            history = self._ip_history.setdefault(ip, [])
            if len(history) >= self._settings.rate_limit_max_per_ip:
                return True
            history.append(now)
            return False

    def _try_acquire(self, ip: str) -> Optional[str]:
        """Reserves a global + per-IP slot. Returns None on success, else which limit was hit."""
        s = self._settings
        with self._lock:
            if self._ip_handshakes.get(ip, 0) >= s.max_handshakes_per_ip:
                return f"per-IP handshake limit ({s.max_handshakes_per_ip}) reached"
            if self._active >= s.max_concurrent_handshakes:
                return f"global handshake capacity ({s.max_concurrent_handshakes}) reached"
            self._active += 1
            self._ip_handshakes[ip] = self._ip_handshakes.get(ip, 0) + 1
        return None

    def _release(self, ip: str) -> None:
        with self._lock:
            remaining = self._ip_handshakes.get(ip, 0) - 1
            if remaining > 0:
                self._ip_handshakes[ip] = remaining
            else:
                self._ip_handshakes.pop(ip, None)
            self._active = max(0, self._active - 1)


def configure_socket(sock: socket.socket) -> None:
    """TCP_NODELAY, as the original gateway sets for every accepted connection."""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass                                               # e.g. a non-TCP socket in tests


def recv_exact(sock: socket.socket, n: int, deadline: float = 0.0) -> Optional[bytes]:
    """Reads exactly n bytes. None if the peer closes, a read times out, or the overall deadline
    (time.monotonic() value, 0 = none) passes. Same behaviour as VpnSession.receive_exact."""
    buffer = bytearray()
    while len(buffer) < n:
        if deadline > 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            sock.settimeout(min(remaining, 5.0))
        try:
            chunk = sock.recv(n - len(buffer))
        except socket.timeout:
            return None
        if not chunk:
            return None
        buffer.extend(chunk)
    return bytes(buffer)
