"""One ESP32 connection from accept to close: phase 1 (handshake) -> 2 (SA) -> 3/4 (tunnel, rekey) -> 5."""
from __future__ import annotations

import socket
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Optional

from vpn.core.config.protocol import MSG_DATA, MSG_REKEY_REQ
from vpn.core.events import Level, Phase, Status
from vpn.phases.connection import HandshakeSlot
from vpn.phases.context import SessionContext, new_session_id
from vpn.phases.data_tunnel import MSG_NAMES, SecureTunnel, TunnelError
from vpn.phases.security_association import report_installed
from vpn.phases.teardown import CloseReason, TunnelWatchdog, close_socket, interrupt_socket, report_closed

if TYPE_CHECKING:
    from .server import Gateway

_RECV_SIZE = 2048


@dataclass
class SessionStats:
    """What the Connected Devices page shows for one session (no key material)."""
    session_id: str
    ip: str
    port: int
    suite: str
    device: Optional[str] = None
    state: str = "handshake"                 # handshake -> tunnel -> closed
    connected_since: Optional[float] = None  # wall-clock time the tunnel opened
    handshake_ms: Optional[float] = None
    handshake_gateway_ms: Optional[float] = None
    spi: Optional[str] = None
    epoch: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    frames_in: int = 0
    frames_out: int = 0
    last_processing_ms: Optional[float] = None
    avg_processing_ms: Optional[float] = None
    rekeys: int = 0
    last_rekey_at: Optional[float] = None
    last_rekey_ms: Optional[float] = None
    close_reason: Optional[str] = None
    _processing_total: float = field(default=0.0, repr=False)
    _data_frames: int = field(default=0, repr=False)

    def record_processing(self, ms: float) -> None:
        """Gateway processing time of one DATA frame (frame received -> ACK sent)."""
        self._processing_total += ms
        self._data_frames += 1
        self.last_processing_ms = ms
        self.avg_processing_ms = self._processing_total / self._data_frames

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if not k.startswith("_")}


class GatewaySession:
    def __init__(self, gateway: "Gateway", sock: socket.socket, peer, slot: Optional[HandshakeSlot],
                 session_id: Optional[str] = None):
        self.gateway = gateway
        self.sock = sock
        self.slot = slot
        self.ctx = SessionContext(session_id or new_session_id(), (peer[0], peer[1]), gateway.suite, gateway.bus)
        self.stats = SessionStats(self.ctx.session_id, peer[0], peer[1], gateway.suite.key)
        self.device_public_key: Optional[bytes] = None
        self._terminate: Optional[tuple] = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ control from other threads
    def terminate(self, reason: CloseReason, detail: Optional[str] = None) -> None:
        """Closes this session from another thread (registry, admin, gateway stop)."""
        with self._lock:
            if self._terminate is None:
                self._terminate = (reason, detail)
        interrupt_socket(self.sock)

    def _send(self, data: bytes) -> None:
        self.sock.sendall(data)
        self.stats.bytes_out += len(data)
        self.stats.frames_out += 1

    def _release_slot(self) -> None:
        if self.slot is not None:
            self.slot.release()
            self.slot = None

    # ------------------------------------------------------------------ main
    def run(self) -> None:
        gw, ctx = self.gateway, self.ctx
        registered = False
        reason, detail = CloseReason.HANDSHAKE_FAILED, None
        try:
            try:
                result = gw.handshake.run(self.sock, ctx)
            finally:
                self._release_slot()
            if result is None:
                reason = self._terminate[0] if self._terminate else CloseReason.HANDSHAKE_FAILED
                return
            self.device_public_key = result.device_public_key
            s = self.stats
            s.device, s.handshake_ms, s.handshake_gateway_ms = result.device_id, result.duration_ms, result.gateway_ms
            s.bytes_in, s.bytes_out = result.bytes_received, result.bytes_sent

            tunnel = SecureTunnel(result.k_session, result.handshake_hash, role="server")
            report_installed(ctx, tunnel.sa, result.handshake_hash)
            s.spi, s.epoch, s.state, s.connected_since = tunnel.sa.spi_hex, 0, "tunnel", time.time()

            gw.sessions.register(result.device_id, self)      # one live tunnel per device
            registered = True
            reason, detail = self._tunnel_loop(tunnel)
        except (ConnectionResetError, BrokenPipeError) as e:
            reason, detail = CloseReason.CONNECTION_ERROR, type(e).__name__
        except OSError as e:
            reason, detail = (self._terminate or (CloseReason.CONNECTION_ERROR, f"{type(e).__name__}: {e}"))
        except Exception as e:                                       # contained to this session
            reason, detail = CloseReason.CONNECTION_ERROR, f"unexpected {type(e).__name__}"
            ctx.emit(Phase.GATEWAY, f"Session error: {type(e).__name__}", level=Level.ERROR, status=Status.FAIL)
        finally:
            self._release_slot()
            if self._terminate and reason in (CloseReason.PEER_CLOSED, CloseReason.CONNECTION_ERROR):
                reason, detail = self._terminate
            if registered:
                gw.sessions.unregister(self.ctx.device, self)
            close_socket(self.sock)
            self.stats.state, self.stats.close_reason = "closed", reason.value
            report_closed(ctx, reason, detail, self._totals())
            gw._session_finished(self)

    def _totals(self) -> dict:
        s = self.stats
        return {"bytes_in": s.bytes_in, "bytes_out": s.bytes_out, "frames_in": s.frames_in,
                "frames_out": s.frames_out, "rekeys": s.rekeys, "spi": s.spi, "epoch": s.epoch}

    def _registration_check(self) -> Optional[CloseReason]:
        allowlist = self.gateway.allowlist
        if allowlist.is_blocked(self.ctx.device):
            return CloseReason.BLOCKED
        if allowlist.public_key(self.ctx.device) != self.device_public_key:
            return CloseReason.REVOKED
        return None

    def _tunnel_loop(self, tunnel: SecureTunnel):
        gw, ctx, s = self.gateway, self.ctx, self.stats
        self.sock.settimeout(gw.settings.tunnel_poll_interval)
        watchdog = TunnelWatchdog(gw.settings, self._registration_check)
        while True:
            if self._terminate:
                return self._terminate
            verdict = watchdog.check(tunnel.key_age)
            if verdict:
                return verdict
            if gw.data.pending(ctx.device or ""):          # typed on the dashboard: push it now
                gw.data.flush_outbox(ctx, tunnel, self._send)
            try:
                chunk = self.sock.recv(_RECV_SIZE)
            except socket.timeout:
                continue
            if not chunk:
                return self._terminate or (CloseReason.PEER_CLOSED, None)
            received_at = time.perf_counter()
            watchdog.received()
            s.bytes_in += len(chunk)
            try:
                for frame in tunnel.feed(chunk):
                    s.frames_in += 1
                    if frame.msg_type == MSG_REKEY_REQ:
                        outcome = gw.rekeyer.handle(ctx, tunnel, frame.payload, frame.wire_bytes, self._send)
                        s.rekeys, s.last_rekey_at, s.last_rekey_ms = s.rekeys + 1, time.time(), outcome.duration_ms
                        s.spi, s.epoch = outcome.new_spi, outcome.epoch
                    elif frame.msg_type == MSG_DATA:
                        gw.rekey_policy.check_data_allowed(tunnel)
                        s.record_processing(gw.data.handle(ctx, tunnel, frame, self._send, received_at))
                    else:
                        raise TunnelError(f"unexpected {MSG_NAMES[frame.msg_type]} from client")
                    received_at = time.perf_counter()
            except TunnelError as e:
                ctx.emit(Phase.DATA_TUNNEL, f"Tunnel error: {e}", level=Level.WARNING, status=Status.FAIL,
                         details={"spi": tunnel.sa.spi_hex, "epoch": tunnel.epoch, "rx_seq": tunnel.rx_seq})
                return CloseReason.TUNNEL_ERROR, str(e)
