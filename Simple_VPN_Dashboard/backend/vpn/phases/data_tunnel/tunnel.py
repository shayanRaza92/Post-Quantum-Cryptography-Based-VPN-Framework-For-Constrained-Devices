from __future__ import annotations

import struct
import time
from typing import Iterator, NamedTuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vpn.core.config.protocol import (FRAME_HEADER_SIZE, GCM_TAG_SIZE, MAX_PLAINTEXT, MSG_DATA, MSG_REKEY_REQ,
                                      MSG_REKEY_RESP)

from ..security_association import (SecurityAssociation, derive_rekeyed_session_key,
                                    derive_security_association)

DIR_C2S = 1
DIR_S2C = 2
MAX_PAYLOAD = MAX_PLAINTEXT - 1
MSG_NAMES = {MSG_DATA: "DATA", MSG_REKEY_REQ: "REKEY_REQ", MSG_REKEY_RESP: "REKEY_RESP"}


class TunnelError(Exception):
    """Authentication failure, replay, or malformed framing. The session must be dropped."""


class Frame(NamedTuple):
    seq: int
    msg_type: int
    payload: bytes
    wire_bytes: int          # size of the whole frame on the wire
    wire: bytes = b""        # the frame exactly as it crossed the network (header + ciphertext + tag)

    @property
    def type_name(self) -> str:
        return MSG_NAMES[self.msg_type]


def _nonce(direction: int, seq: int) -> bytes:
    return struct.pack(">IQ", direction, seq)


class SecureTunnel:
    """One tunnel = a series of SAs (epoch 0, 1, ...) all bound to the same handshake hash TH."""

    def __init__(self, k_session: bytes, handshake_hash: bytes, role: str = "server"):
        if role not in ("server", "client"):
            raise ValueError("role must be 'server' or 'client'")
        self.role = role
        self.handshake_hash = handshake_hash
        self._buf = bytearray()
        self.install(k_session, 0)

    def install(self, k_session: bytes, epoch: int) -> SecurityAssociation:
        """Installs the SA of `epoch` (new SPI and keys), deletes the old one, restarts both counters."""
        sa = derive_security_association(self.handshake_hash, k_session, epoch)
        self._k_session, self.sa = k_session, sa
        tx_key, rx_key = (sa.k_s2c, sa.k_c2s) if self.role == "server" else (sa.k_c2s, sa.k_s2c)
        self._tx_dir, self._rx_dir = (DIR_S2C, DIR_C2S) if self.role == "server" else (DIR_C2S, DIR_S2C)
        self._tx, self._rx = AESGCM(tx_key), AESGCM(rx_key)
        self.tx_seq = 0
        self.rx_seq = 0
        self.key_started = time.monotonic()
        return sa

    def rekey(self, shared_secret: bytes, epoch: int) -> SecurityAssociation:
        if len(shared_secret) != 32:
            raise ValueError("shared secret must be 32 bytes")
        return self.install(derive_rekeyed_session_key(self._k_session, shared_secret, epoch), epoch)

    @property
    def spi(self) -> int:
        return self.sa.spi

    @property
    def epoch(self) -> int:
        return self.sa.epoch

    @property
    def key_age(self) -> float:
        return time.monotonic() - self.key_started

    def _aad(self, header: bytes) -> bytes:
        return struct.pack(">II", self.sa.spi, self.sa.epoch) + header

    def seal(self, payload: bytes, msg_type: int = MSG_DATA) -> bytes:
        if not 0 < len(payload) <= MAX_PAYLOAD:
            raise ValueError("payload length out of range")
        plaintext = bytes([msg_type]) + payload
        header = struct.pack(">HQ", 8 + len(plaintext) + GCM_TAG_SIZE, self.tx_seq)
        ct_tag = self._tx.encrypt(_nonce(self._tx_dir, self.tx_seq), plaintext, self._aad(header))
        self.tx_seq += 1
        return header + ct_tag

    def feed(self, data: bytes) -> Iterator[Frame]:
        """Yields every complete, authenticated frame. The keys may be changed with rekey() between
        two yielded frames (the next frame is then checked with the new SA)."""
        self._buf.extend(data)
        while len(self._buf) >= 2:
            body_len = struct.unpack(">H", self._buf[:2])[0]
            if not (8 + 2 + GCM_TAG_SIZE <= body_len <= 8 + MAX_PLAINTEXT + GCM_TAG_SIZE):
                raise TunnelError(f"invalid frame length {body_len}")
            if len(self._buf) < 2 + body_len:
                return
            frame = bytes(self._buf[:2 + body_len])
            del self._buf[:2 + body_len]
            header, ct_tag = frame[:FRAME_HEADER_SIZE], frame[FRAME_HEADER_SIZE:]
            seq = struct.unpack(">Q", header[2:])[0]
            if seq != self.rx_seq:
                raise TunnelError(f"replay/reorder detected (got seq={seq}, expected {self.rx_seq})")
            try:
                plaintext = self._rx.decrypt(_nonce(self._rx_dir, seq), ct_tag, self._aad(header))
            except InvalidTag:
                raise TunnelError("AES-GCM authentication FAILED (tampered frame)") from None
            self.rx_seq += 1
            if plaintext[0] not in MSG_NAMES:
                raise TunnelError(f"unknown message type 0x{plaintext[0]:02X}")
            yield Frame(seq, plaintext[0], plaintext[1:], len(frame), frame)

    def __repr__(self) -> str:
        return f"<SecureTunnel {self.role} SPI {self.sa.spi_hex} epoch {self.epoch}>"

    def __getstate__(self):
        raise TypeError("a tunnel cannot be pickled or copied")
