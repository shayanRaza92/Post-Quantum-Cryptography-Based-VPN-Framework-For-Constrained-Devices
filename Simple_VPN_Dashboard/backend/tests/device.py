"""
A device-side protocol implementation for AUTOMATED TESTS ONLY (the dashboard never impersonates a
device). Built from the registry's algorithms (initiate / identity_from_seed) and the dashboard's own
message functions. The parity tests use the ORIGINAL SimClient instead (tests/parity/).
"""
from __future__ import annotations

import os
import socket
import struct
from typing import Callable, Optional

from vpn.core.config.protocol import (AUTH_FAIL_TOKEN, AUTH_OK_TOKEN, CLIENT_CONFIRM_LABEL, MSG_DATA,
                                      MSG_REKEY_REQ, MSG_REKEY_RESP, PROTOCOL_VERSION, SERVER_CONFIRM_LABEL)
from vpn.phases.data_tunnel import SecureTunnel
from vpn.phases.handshake import client_transcript_digest, device_id_field, server_transcript_digest
from vpn.phases.key_exchange import confirmation_tag, derive_session_keys
from vpn.phases.security_association import handshake_hash


class Rejected(Exception):
    def __init__(self, outcome: str):
        super().__init__(outcome)
        self.outcome = outcome           # "AUTH_NO" or "closed"


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


class TestDevice:
    __test__ = False                     # not a pytest test class

    def __init__(self, registry, suite_key: str, device_id: str, gateway_public_key: bytes,
                 seed: Optional[bytes] = None):
        self.suite = registry.suite(suite_key)
        self.sizes = registry.message_sizes(self.suite)
        self.auth = registry.authentication(self.suite.authentication)
        self.kex = registry.key_exchange(self.suite.key_exchange)
        self.device_id = device_id
        self.identity = self.auth.identity_from_seed(seed or os.urandom(32))
        self.gateway_public_key = gateway_public_key
        self.sock: Optional[socket.socket] = None
        self.tunnel: Optional[SecureTunnel] = None
        self.k_session = None

    @property
    def public_key(self) -> bytes:
        return self.identity.public_key

    def msg1(self, nonce: bytes, share: bytes, suite_id: Optional[int] = None, version: int = PROTOCOL_VERSION,
             id_field: Optional[bytes] = None) -> bytes:
        return (bytes([version, self.suite.id if suite_id is None else suite_id])
                + (id_field if id_field is not None else device_id_field(self.device_id)) + nonce + share)

    def connect(self, port: int, *, mutate_msg1: Optional[Callable[[bytes], bytes]] = None,
                client_share: Optional[bytes] = None, corrupt_signature=False, corrupt_tag=False,
                stop_after_msg2=False, timeout=10.0) -> "TestDevice":
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        kex = self.kex.initiate()
        n_cli = os.urandom(32)
        m1 = self.msg1(n_cli, client_share if client_share is not None else kex.client_share)
        if mutate_msg1:
            m1 = mutate_msg1(m1)
        self.sock.sendall(m1)
        try:
            m2 = recv_exact(self.sock, self.sizes.msg2_server_proof)
        except (ConnectionError, OSError):
            raise Rejected("closed") from None
        n_srv = m2[:32]
        share = m2[32:32 + self.kex.server_share_size]
        sig = m2[32 + self.kex.server_share_size:]
        if not self.auth.verify(self.gateway_public_key, server_transcript_digest(m1, n_srv, share), sig):
            raise AssertionError("gateway signature invalid")
        if stop_after_msg2:
            return self
        keys = derive_session_keys(kex.finish(share), n_cli, n_srv)
        h_cli = client_transcript_digest(m1, m2)
        signature = self.identity.sign(h_cli)
        if corrupt_signature:
            signature = bytes([signature[0] ^ 1]) + signature[1:]
        tag = confirmation_tag(keys.k_confirm, CLIENT_CONFIRM_LABEL, h_cli)
        if corrupt_tag:
            tag = bytes([tag[0] ^ 1]) + tag[1:]
        m3 = signature + tag
        self.sock.sendall(m3)
        try:
            verdict = recv_exact(self.sock, 8)
        except (ConnectionError, OSError):
            raise Rejected("closed") from None
        if verdict == AUTH_FAIL_TOKEN:
            raise Rejected("AUTH_NO")
        assert verdict == AUTH_OK_TOKEN
        server_tag = recv_exact(self.sock, 32)
        assert server_tag == confirmation_tag(keys.k_confirm, SERVER_CONFIRM_LABEL, h_cli)
        th = handshake_hash(m1, m2, m3, verdict + server_tag, self.public_key, self.gateway_public_key)
        self.k_session = keys.k_session
        self.tunnel = SecureTunnel(keys.k_session, th, role="client")
        self.messages = (m1, m2, m3, verdict + server_tag)
        return self

    def _wait_for(self, msg_type: int) -> bytes:
        """Next frame of that type; other frames that arrive meanwhile are kept in self._inbox."""
        inbox = self.__dict__.setdefault("_inbox", [])
        while True:
            for i, (t, payload) in enumerate(inbox):
                if t == msg_type:
                    del inbox[i]
                    return payload
            data = self.sock.recv(65536)
            if not data:
                raise ConnectionError("closed")
            inbox.extend((f.msg_type, f.payload) for f in self.tunnel.feed(data))

    def receive(self, timeout: float = 5.0) -> str:
        """Next DATA message from the gateway (e.g. one typed on the dashboard)."""
        self.sock.settimeout(timeout)
        try:
            return self._wait_for(MSG_DATA).decode()
        finally:
            self.sock.settimeout(None)

    def send(self, text: str) -> str:
        self.sock.sendall(self.tunnel.seal(text.encode()))
        return self._wait_for(MSG_DATA).decode()

    def rekey(self, epoch: Optional[int] = None, share: Optional[bytes] = None) -> None:
        epoch = self.tunnel.epoch + 1 if epoch is None else epoch
        kex = self.kex.initiate()
        self.sock.sendall(self.tunnel.seal(struct.pack(">I", epoch) + (share or kex.client_share), MSG_REKEY_REQ))
        resp = self._wait_for(MSG_REKEY_RESP)
        self.tunnel.rekey(kex.finish(resp[4:]), struct.unpack(">I", resp[:4])[0])

    def closed_by_peer(self, timeout=5.0) -> bool:
        self.sock.settimeout(timeout)
        try:
            return self.sock.recv(1) == b""
        except (ConnectionResetError, BrokenPipeError):
            return True
        except socket.timeout:
            return False

    def close(self):
        if self.sock:
            self.sock.close()
