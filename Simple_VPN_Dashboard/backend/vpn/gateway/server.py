"""
The gateway server (refactored from VpnGateway in laptop_server/server.py): listens on TCP, applies the
phase-0 limits, and runs every accepted connection as a GatewaySession in its own thread.

It runs ONE suite at a time (the ESP32 firmware is fixed per suite). Switching pairs = flash the
boards, then stop() this gateway and start a new one with the other suite.
The gateway identity is derived from the existing seed in the original config.py files, so the
boards' pinned key still matches. The seed itself is never stored, shown or returned.
"""
from __future__ import annotations

import socket
import threading
import time
from pathlib import Path
from typing import Callable, List, Optional

from vpn.core.config import ORIGINAL_GATEWAY_DIRS, GatewaySettings
from vpn.core.config.originals import load_gateway_seed
from vpn.core.events import EventBus, Level, Phase, Status
from vpn.core.registry import AlgorithmRegistry, default_registry
from vpn.phases.authentication import Authenticator, DeviceAllowlist
from vpn.phases.connection import ConnectionGuard, configure_socket
from vpn.phases.context import new_session_id
from vpn.phases.data_tunnel import DataHandler, TrafficLog
from vpn.phases.handshake import HandshakeResponder
from vpn.phases.key_exchange import KeyExchangeStep
from vpn.phases.rekeying import RekeyPolicy, Rekeyer
from vpn.phases.teardown import CloseReason, close_socket

from .registry import SessionRegistry
from .session import GatewaySession

ALLOWLIST_FILE = "authorized_devices.json"


class GatewayError(RuntimeError):
    pass


def local_ip() -> str:
    """The laptop's address on the network the boards use (no packet is actually sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


class Gateway:
    def __init__(self, suite_key: str, bus: EventBus, settings: Optional[GatewaySettings] = None, *,
                 registry: Optional[AlgorithmRegistry] = None, allowlist_path: Optional[Path] = None,
                 is_blocked: Optional[Callable[[str], bool]] = None, seed: Optional[bytes] = None,
                 host: Optional[str] = None, port: Optional[int] = None):
        registry = registry or default_registry()
        self.suite = registry.suite(suite_key)
        ok, why = registry.suite_availability(self.suite)
        if not ok:
            raise GatewayError(f"{self.suite.name} is not available: {why}")
        self.bus = bus
        self.settings = settings or GatewaySettings()
        self.host = host if host is not None else self.settings.host
        self._requested_port = port if port is not None else self.settings.port_for(suite_key)
        self.sizes = registry.message_sizes(self.suite)

        auth_alg = registry.authentication(self.suite.authentication)
        kex_alg = registry.key_exchange(self.suite.key_exchange)
        identity = auth_alg.identity_from_seed(seed if seed is not None else load_gateway_seed())
        self.allowlist_path = Path(allowlist_path or ORIGINAL_GATEWAY_DIRS[suite_key] / ALLOWLIST_FILE)
        self.allowlist = DeviceAllowlist(self.allowlist_path, auth_alg, bus, is_blocked)
        self.authenticator = Authenticator(auth_alg, identity, self.allowlist)
        self.handshake = HandshakeResponder(self.suite, self.authenticator, KeyExchangeStep(kex_alg),
                                            self.settings.handshake_timeout_for(suite_key))
        self.rekey_policy = RekeyPolicy(self.settings)
        self.rekeyer = Rekeyer(kex_alg, self.rekey_policy)
        self.show_payloads = False
        self.traffic = TrafficLog()
        self.data = DataHandler(lambda: self.show_payloads, self.traffic)
        self.guard = ConnectionGuard(self.settings, bus)
        self.sessions = SessionRegistry()

        self._all: set = set()                # every session thread still running (incl. handshakes)
        self._all_lock = threading.Lock()
        self._server: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self.started_at: Optional[float] = None

    # ------------------------------------------------------------------ public facts
    @property
    def gateway_public_key_fingerprint(self) -> str:
        return self.authenticator.identity.public_key_fingerprint

    @property
    def port(self) -> int:
        return self._server.getsockname()[1] if self._server else self._requested_port

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def status(self) -> dict:
        return {"running": self.running, "suite": self.suite.to_dict(), "host": self.host, "port": self.port,
                "lan_ip": local_ip(), "started_at": self.started_at,
                "gateway_public_key_fingerprint": self.gateway_public_key_fingerprint,
                "allowlist_file": str(self.allowlist_path), "active_handshakes": self.guard.active_handshakes,
                "tunnels": len(self.sessions), "message_sizes": self.sizes.to_dict(),
                "show_payloads": self.show_payloads}

    def session_list(self) -> List[dict]:
        return [s.stats.to_dict() for s in self.sessions.all()]

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        if self.running:
            raise GatewayError("gateway already running")
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.bind((self.host, self._requested_port))
        except OSError as e:
            server.close()
            self.bus.emit(Phase.GATEWAY, f"Gateway could not listen on {self.host}:{self._requested_port} ({e.strerror})",
                          level=Level.ERROR, status=Status.FAIL)
            raise GatewayError(f"cannot listen on {self.host}:{self._requested_port}: {e.strerror}") from None
        server.listen(64)
        server.settimeout(0.5)                # so the accept loop notices stop()
        self._server, self._stop = server, threading.Event()
        self.started_at = time.time()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True, name=f"gateway-{self.suite.key}")
        self._thread.start()
        devices = self.allowlist.load()
        self.bus.emit(Phase.GATEWAY, f"Gateway listening on {self.host}:{self.port} with {self.suite.name}",
                      status=Status.OK, algorithm=self.suite.name,
                      details={"suite": f"0x{self.suite.id:02X}", "port": self.port, "lan_ip": local_ip(),
                               "registered_devices": sorted(devices),
                               "gateway_public_key_fingerprint": self.gateway_public_key_fingerprint})
        for group in self.allowlist.duplicate_keys():
            self.bus.emit(Phase.DEVICES, f"Devices {', '.join(group)} share the same public key",
                          level=Level.WARNING, status=Status.FAIL, details={"devices": group})

    def stop(self, timeout: float = 5.0) -> None:
        if self._server is None:
            return
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)
        close_socket(self._server)
        with self._all_lock:
            sessions = list(self._all)
        for session in sessions:
            session.terminate(CloseReason.GATEWAY_STOPPED)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._all_lock:
                if not self._all:
                    break
            time.sleep(0.02)
        self._server = None
        self.bus.emit(Phase.GATEWAY, f"Gateway stopped ({self.suite.name})", algorithm=self.suite.name)

    def disconnect(self, device_id: str, reason: CloseReason = CloseReason.ADMIN_DISCONNECT) -> bool:
        session = self.sessions.get(device_id)
        if session is None:
            return False
        session.terminate(reason)
        return True

    # ------------------------------------------------------------------ internals
    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, peer = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                time.sleep(0.1)               # e.g. EMFILE: never end the loop, it would kill every tunnel
                continue
            self._dispatch(conn, peer)

    def _dispatch(self, conn: socket.socket, peer) -> None:
        slot, session, session_id = None, None, new_session_id()
        try:
            conn.settimeout(None)
            self.bus.emit(Phase.CONNECTION, f"TCP connection from {peer[0]}:{peer[1]}", session_id=session_id,
                          status=Status.OK, details={"ip": peer[0], "port": peer[1], "tcp_nodelay": True})
            slot = self.guard.admit(peer[0], peer[1], session_id)
            if slot is None:
                close_socket(conn)
                return
            configure_socket(conn)
            session = GatewaySession(self, conn, peer, slot, session_id)
            with self._all_lock:
                self._all.add(session)
            threading.Thread(target=session.run, daemon=True, name=f"session-{peer[0]}:{peer[1]}").start()
            slot = None                        # the session owns the slot now
        except Exception as e:
            self.bus.emit(Phase.CONNECTION, f"Could not start a session for {peer[0]} ({type(e).__name__})",
                          level=Level.ERROR, status=Status.FAIL)
            if session is not None:
                self._session_finished(session)
            if slot is not None:
                slot.release()
            close_socket(conn)

    def _session_finished(self, session: GatewaySession) -> None:
        with self._all_lock:
            self._all.discard(session)
