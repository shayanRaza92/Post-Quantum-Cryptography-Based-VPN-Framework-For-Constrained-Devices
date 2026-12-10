from __future__ import annotations

import re
import threading
import time
from collections import deque
from typing import Callable, Deque, Dict, List, Optional

from vpn.core.events import Level, Phase, Status

from ..context import SessionContext
from .tunnel import MAX_PAYLOAD, Frame, SecureTunnel

_LONG_HEX = re.compile(r"[0-9a-fA-F]{48,}")
_PREVIEW_CHARS = 200


def ack_payload(device_id: str, payload: bytes) -> bytes:
    """The original gateway's answer to every DATA message."""
    text = payload.decode("utf-8", errors="replace")
    return f"SERVER_ACK_FOR_{device_id}: {text}".encode("utf-8")[:MAX_PAYLOAD]


def payload_preview(payload: bytes) -> str:
    """Decrypted text for the 'show payloads' option. Anything that looks like key material is masked."""
    text = payload.decode("utf-8", errors="replace")
    text = _LONG_HEX.sub(lambda m: f"[{len(m.group())} hex characters hidden]", text)
    return text if len(text) <= _PREVIEW_CHARS else text[:_PREVIEW_CHARS] + "…"


_WIRE_SHOWN = 64          # bytes of each encrypted frame shown on the dashboard
_HEARTBEAT = re.compile(r"(\[[^\]]*\] )?STATUS_PING #\d+")
MAX_DASHBOARD_MESSAGE = 200   # characters; the board prints received text with %.*s (1 KB frame limit)


def is_heartbeat(payload: bytes) -> bool:
    """The firmware's automatic message every 1.5 s ("[esp32-01] STATUS_PING #12")."""
    return bool(_HEARTBEAT.fullmatch(payload.decode("utf-8", errors="replace").strip()))


def wire_hex(frame: bytes) -> str:
    """The start of an encrypted frame as spaced hex ("1a 2b 3c ..."). This is ciphertext, i.e. exactly
    what anyone on the Wi-Fi can capture, never a key. Spaced so it reads like a packet capture."""
    shown = " ".join(f"{b:02x}" for b in frame[:_WIRE_SHOWN])
    return shown + (" …" if len(frame) > _WIRE_SHOWN else "")


class TrafficLog:
    """The last messages through the tunnel, each shown twice: as the readable text it would be WITHOUT
    the VPN, and as the AES-256-GCM frame that actually crossed the network WITH the VPN.
    Kept in memory only (never in the database); the text is masked like payload_preview()."""

    def __init__(self, keep: int = 200):
        self._items: deque = deque(maxlen=keep)
        self._lock = threading.Lock()
        self._next_id = 1

    def add(self, *, device: Optional[str], session_id: str, suite: str, direction: str, seq: int, epoch: int,
            payload: bytes, wire: bytes, kind: str = "message") -> None:
        """kind: "heartbeat" (automatic ping and its ACK), "message" (typed on the board), "reply" (the
        gateway's ACK of a message) or "dashboard" (typed on the dashboard and sent to the board)."""
        with self._lock:
            self._items.append({
                "id": self._next_id, "ts": time.time(), "device": device, "session_id": session_id,
                "suite": suite, "direction": direction, "seq": seq, "epoch": epoch, "kind": kind,
                "plaintext": payload_preview(payload), "plaintext_bytes": len(payload),
                "encrypted": wire_hex(wire), "encrypted_bytes": len(wire),
            })
            self._next_id += 1

    def items(self, after: int = 0, limit: int = 100, device: Optional[str] = None) -> List[dict]:
        with self._lock:
            out = [i for i in self._items if i["id"] > after and (device is None or i["device"] == device)]
        return out[-limit:]

    @property
    def latest_id(self) -> int:
        """Id of the newest message (0 if none). Ids restart at 1 with every new gateway."""
        with self._lock:
            return self._next_id - 1

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


class DataHandler:
    """Answers DATA frames. Events carry the size and sequence number; the decrypted text only when
    show_payloads() returns True (off by default)."""

    def __init__(self, show_payloads: Callable[[], bool] = lambda: False, traffic: Optional[TrafficLog] = None):
        self._show_payloads = show_payloads
        self.traffic = traffic
        self._outbox: Dict[str, Deque[bytes]] = {}
        self._outbox_lock = threading.Lock()

    def queue_message(self, device: str, text: str) -> int:
        """A message typed on the dashboard for one device. It is sealed and sent by that session's own
        thread (flush_outbox, called on every pass of the tunnel loop, i.e. within tunnel_poll_interval),
        so frames never interleave with the session's ACKs or rekeys. Returns how many wait."""
        payload = text.encode("utf-8")[:MAX_PAYLOAD]
        with self._outbox_lock:
            q = self._outbox.setdefault(device, deque(maxlen=20))
            q.append(payload)
            return len(q)

    def pending(self, device: str) -> int:
        with self._outbox_lock:
            return len(self._outbox.get(device, ()))

    def drop_outbox(self, device: str) -> None:
        with self._outbox_lock:
            self._outbox.pop(device, None)

    def _take_outbox(self, device: str) -> List[bytes]:
        with self._outbox_lock:
            q = self._outbox.pop(device, None)
        return list(q) if q else []

    def flush_outbox(self, ctx: SessionContext, tunnel: SecureTunnel, send: Callable[[bytes], None]) -> int:
        """Seals and sends the messages typed on the dashboard for this session's device. The firmware
        reads the tunnel all the time, so this needs no message from the board first."""
        texts = self._take_outbox(ctx.device or "")
        common = dict(device=ctx.device, session_id=ctx.session_id, suite=ctx.suite.key, epoch=tunnel.epoch)
        for text in texts:
            sealed = tunnel.seal(text)
            seq = tunnel.tx_seq - 1
            send(sealed)
            if self.traffic is not None:
                self.traffic.add(direction="to_device", seq=seq, payload=text, wire=sealed, kind="dashboard", **common)
            ctx.emit(Phase.DATA_TUNNEL, f"Dashboard message delivered to {ctx.device} ({len(text)} B, "
                     f"{len(sealed)} B encrypted)", status=Status.OK, algorithm="AES-256-GCM",
                     bytes=len(sealed), details={"tx_seq": seq, "spi": tunnel.sa.spi_hex})
        return len(texts)

    def handle(self, ctx: SessionContext, tunnel: SecureTunnel, frame: Frame, send: Callable[[bytes], None],
               received_at: float) -> float:
        """Seals and sends the ACK. Returns the gateway processing time in ms (frame received -> ACK sent)."""
        reply_text = ack_payload(ctx.device or "", frame.payload)
        reply = tunnel.seal(reply_text)
        tx_seq = tunnel.tx_seq - 1
        send(reply)
        processing_ms = (time.perf_counter() - received_at) * 1000.0
        heartbeat = is_heartbeat(frame.payload)
        common = dict(device=ctx.device, session_id=ctx.session_id, suite=ctx.suite.key, epoch=tunnel.epoch)
        if self.traffic is not None:
            self.traffic.add(direction="to_gateway", seq=frame.seq, payload=frame.payload, wire=frame.wire,
                             kind="heartbeat" if heartbeat else "message", **common)
            self.traffic.add(direction="to_device", seq=tx_seq, payload=reply_text, wire=reply,
                             kind="heartbeat" if heartbeat else "reply", **common)
        if not heartbeat:
            ctx.emit(Phase.DATA_TUNNEL, f"Message from {ctx.device} ({len(frame.payload)} B, "
                     f"{frame.wire_bytes} B encrypted)", status=Status.OK, algorithm="AES-256-GCM",
                     bytes=frame.wire_bytes, details={"rx_seq": frame.seq, "spi": tunnel.sa.spi_hex})
        self.flush_outbox(ctx, tunnel, send)
        details = {"rx_seq": frame.seq, "tx_seq": tx_seq, "rx_payload_bytes": len(frame.payload),
                   "rx_frame_bytes": frame.wire_bytes, "tx_frame_bytes": len(reply),
                   "spi": tunnel.sa.spi_hex, "epoch": tunnel.epoch}
        raw = None
        if self._show_payloads():
            raw = f"received: {payload_preview(frame.payload)}\nreplied:  {payload_preview(ack_payload(ctx.device or '', frame.payload))}"
        ctx.emit(Phase.DATA_TUNNEL,
                 f"DATA #{frame.seq} ({frame.wire_bytes} B) -> ACK #{tx_seq} ({len(reply)} B)",
                 level=Level.DEBUG, status=Status.OK, algorithm="AES-256-GCM", duration_ms=processing_ms,
                 bytes=frame.wire_bytes + len(reply), details=details, raw=raw)
        return processing_ms
