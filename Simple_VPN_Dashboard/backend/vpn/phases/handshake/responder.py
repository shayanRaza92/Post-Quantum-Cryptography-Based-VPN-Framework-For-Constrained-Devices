"""The gateway's side of the handshake over one TCP connection."""
from __future__ import annotations

import hmac
import os
import socket
import time
from dataclasses import dataclass
from typing import Optional

from vpn.core.config.protocol import (CHALLENGE_NONCE_LENGTH, CLIENT_CONFIRM_LABEL, KEY_CONFIRM_LENGTH,
                                      MSG1_HEADER_LENGTH, SERVER_CONFIRM_LABEL)
from vpn.core.events import Level, Phase, Status
from vpn.core.fingerprint import fingerprint
from vpn.core.registry import KeyExchangeError, Suite

from ..authentication import Authenticator
from ..connection import recv_exact
from ..context import SessionContext
from ..key_exchange import KeyExchangeStep, confirmation_tag
from ..security_association import handshake_hash
from .messages import (HelloError, build_server_proof, build_verdict, client_transcript_digest, parse_client_hello,
                       server_transcript_digest, split_client_proof)


@dataclass(repr=False)
class HandshakeResult:
    device_id: str
    device_public_key: bytes
    k_session: bytes
    handshake_hash: bytes
    duration_ms: float           # MSG 1 received -> MSG 4 sent (includes waiting for the device)
    gateway_ms: float            # time the gateway itself spent (excludes waiting for MSG 3)
    bytes_received: int
    bytes_sent: int

    def __repr__(self) -> str:
        return f"<HandshakeResult {self.device_id} TH {fingerprint(self.handshake_hash)}>"


class HandshakeResponder:
    def __init__(self, suite: Suite, authenticator: Authenticator, key_exchange: KeyExchangeStep, timeout_s: float):
        self.suite = suite
        self.auth = authenticator
        self.kex = key_exchange
        self.timeout_s = timeout_s
        self.msg1_size = MSG1_HEADER_LENGTH + key_exchange.algorithm.client_share_size
        self.msg3_size = authenticator.algorithm.signature_size + KEY_CONFIRM_LENGTH

    def _fail(self, ctx: SessionContext, message: str, **fields) -> None:
        ctx.emit(Phase.HANDSHAKE, message, level=Level.WARNING, status=Status.FAIL, algorithm=self.suite.name, **fields)

    def run(self, sock: socket.socket, ctx: SessionContext) -> Optional[HandshakeResult]:
        """None if the handshake failed (every failure is reported as an event)."""
        deadline = time.monotonic() + self.timeout_s

        # ---------------------------------------------------------------- MSG 1
        msg1 = recv_exact(sock, self.msg1_size, deadline)
        if msg1 is None:
            self._fail(ctx, f"MSG 1 not received (connection closed or {self.timeout_s:.0f} s timeout)")
            return None
        t_start = time.perf_counter()
        try:
            hello = parse_client_hello(msg1, self.suite.id, self.kex.algorithm.client_share_size)
        except HelloError as e:
            self._fail(ctx, f"MSG 1 rejected: {e}", bytes=len(msg1), details={"suite_byte": f"0x{msg1[1]:02X}"})
            return None
        ctx.device = hello.device_id
        ctx.emit(Phase.HANDSHAKE, f"MSG 1 Client Hello received ({len(msg1)} B)", status=Status.OK,
                 algorithm=self.suite.name, bytes=len(msg1),
                 details={"message": 1, "suite": f"0x{hello.suite_id:02X}",
                          "client_nonce_fingerprint": fingerprint(hello.client_nonce)})

        device_key = self.auth.lookup(ctx, hello.device_id)
        if device_key is None:
            return None

        # ---------------------------------------------------------------- MSG 2
        server_nonce = os.urandom(CHALLENGE_NONCE_LENGTH)
        try:
            kex = self.kex.respond(ctx, hello.client_share)
        except KeyExchangeError:
            self._fail(ctx, "Handshake aborted before MSG 2: client key share rejected")
            return None
        h_srv = server_transcript_digest(msg1, server_nonce, kex.server_share)
        msg2 = build_server_proof(server_nonce, kex.server_share, self.auth.sign(ctx, h_srv))
        sock.sendall(msg2)
        t_msg2_sent = time.perf_counter()
        ctx.emit(Phase.HANDSHAKE, f"MSG 2 Server Proof sent ({len(msg2)} B)", status=Status.OK,
                 algorithm=self.suite.name, bytes=len(msg2), duration_ms=(t_msg2_sent - t_start) * 1000.0,
                 details={"message": 2, "server_nonce_fingerprint": fingerprint(server_nonce)})
        keys = self.kex.derive(ctx, kex.shared_secret, hello.client_nonce, server_nonce)
        t_wait = time.perf_counter()

        # ---------------------------------------------------------------- MSG 3
        msg3 = recv_exact(sock, self.msg3_size, deadline)
        t_msg3 = time.perf_counter()
        accepted, h_cli = False, None
        if msg3 is None:
            self._fail(ctx, "MSG 3 not received (connection closed or handshake timeout)")
        else:
            ctx.emit(Phase.HANDSHAKE, f"MSG 3 Client Proof received ({len(msg3)} B)", status=Status.OK,
                     algorithm=self.suite.name, bytes=len(msg3), duration_ms=(t_msg3 - t_wait) * 1000.0,
                     details={"message": 3, "waited_ms": round((t_msg3 - t_wait) * 1000.0, 3)})
            signature, tag = split_client_proof(msg3, self.auth.algorithm.signature_size)
            h_cli = client_transcript_digest(msg1, msg2)
            if self.auth.verify_device(ctx, device_key, h_cli, signature):
                accepted = hmac.compare_digest(tag, confirmation_tag(keys.k_confirm, CLIENT_CONFIRM_LABEL, h_cli))
                ctx.emit(Phase.KEY_EXCHANGE,
                         f"Client key-confirmation tag {'VALID' if accepted else 'INVALID'} (HMAC-SHA256)",
                         level=Level.INFO if accepted else Level.WARNING,
                         status=Status.OK if accepted else Status.FAIL, algorithm="HMAC-SHA256",
                         details={"tag_fingerprint": fingerprint(tag)})

        # ---------------------------------------------------------------- MSG 4
        server_tag = confirmation_tag(keys.k_confirm, SERVER_CONFIRM_LABEL, h_cli) if accepted else b""
        msg4 = build_verdict(accepted, server_tag)
        try:
            sock.sendall(msg4)
        except OSError as e:
            self._fail(ctx, f"MSG 4 could not be sent ({type(e).__name__})")
            return None
        t_end = time.perf_counter()
        ctx.emit(Phase.HANDSHAKE, f"MSG 4 {'AUTH_OK' if accepted else 'AUTH_NO'} sent ({len(msg4)} B)",
                 level=Level.INFO if accepted else Level.WARNING, status=Status.OK if accepted else Status.FAIL,
                 algorithm=self.suite.name, bytes=len(msg4), details={"message": 4, "accepted": accepted})
        if not accepted:
            return None

        th = handshake_hash(msg1, msg2, msg3, msg4, device_key, self.auth.gateway_public_key)
        total_ms = (t_end - t_start) * 1000.0
        gateway_ms = total_ms - (t_msg3 - t_wait) * 1000.0
        received, sent = len(msg1) + len(msg3), len(msg2) + len(msg4)
        ctx.emit(Phase.HANDSHAKE,
                 f"Mutual authentication and key exchange complete ({received + sent} B, "
                 f"gateway processing {gateway_ms:.1f} ms)",
                 status=Status.OK, algorithm=self.suite.name, duration_ms=total_ms, bytes=received + sent,
                 details={"gateway_ms": round(gateway_ms, 3), "bytes_received": received, "bytes_sent": sent,
                          "th_fingerprint": fingerprint(th)})
        return HandshakeResult(hello.device_id, device_key, keys.k_session, th, total_ms, gateway_ms, received, sent)
