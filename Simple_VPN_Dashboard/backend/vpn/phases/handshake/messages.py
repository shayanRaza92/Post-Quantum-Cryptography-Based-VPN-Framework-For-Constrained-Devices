"""Wire format of MSG 1-4 and the two transcript digests (pure functions, no I/O)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Tuple

from vpn.core.config.protocol import (AUTH_FAIL_TOKEN, AUTH_OK_TOKEN, CHALLENGE_NONCE_LENGTH,
                                      CLIENT_TRANSCRIPT_LABEL, DEVICE_ID_LENGTH, KEY_CONFIRM_LENGTH,
                                      MSG1_HEADER_LENGTH, PROTOCOL_VERSION, SERVER_TRANSCRIPT_LABEL)

_DEVICE_ID = re.compile(rb"[a-zA-Z0-9_-]{1,16}")


class HelloError(ValueError):
    """MSG 1 is not acceptable. The connection is closed without a verdict."""


@dataclass(frozen=True)
class ClientHello:
    version: int
    suite_id: int
    device_id: str
    client_nonce: bytes
    client_share: bytes
    raw: bytes


def device_id_field(device_id: str) -> bytes:
    raw = device_id.encode("ascii")
    if not _DEVICE_ID.fullmatch(raw):
        raise ValueError("device ID must be 1-16 characters of a-z, A-Z, 0-9, '_' or '-'")
    return raw.ljust(DEVICE_ID_LENGTH, b"\x00")


def parse_client_hello(raw: bytes, suite_id: int, share_size: int) -> ClientHello:
    if len(raw) != MSG1_HEADER_LENGTH + share_size:
        raise HelloError(f"MSG 1 is {len(raw)} B, expected {MSG1_HEADER_LENGTH + share_size} B")
    version, alg = raw[0], raw[1]
    if version != PROTOCOL_VERSION:
        raise HelloError(f"unsupported protocol version 0x{version:02X}")
    if alg != suite_id:
        raise HelloError(f"suite 0x{alg:02X} offered, the gateway runs suite 0x{suite_id:02X}")
    id_field = raw[2:2 + DEVICE_ID_LENGTH].rstrip(b"\x00")
    if b"\x00" in id_field or not _DEVICE_ID.fullmatch(id_field):
        raise HelloError("malformed device ID")
    nonce_end = 2 + DEVICE_ID_LENGTH + CHALLENGE_NONCE_LENGTH
    return ClientHello(version, alg, id_field.decode("ascii"), raw[2 + DEVICE_ID_LENGTH:nonce_end],
                       raw[nonce_end:], raw)


def server_transcript_digest(msg1: bytes, server_nonce: bytes, server_share: bytes) -> bytes:
    return hashlib.sha256(SERVER_TRANSCRIPT_LABEL + msg1 + server_nonce + server_share).digest()


def client_transcript_digest(msg1: bytes, msg2: bytes) -> bytes:
    return hashlib.sha256(CLIENT_TRANSCRIPT_LABEL + msg1 + msg2).digest()


def build_server_proof(server_nonce: bytes, server_share: bytes, signature: bytes) -> bytes:
    return server_nonce + server_share + signature


def split_client_proof(msg3: bytes, signature_size: int) -> Tuple[bytes, bytes]:
    if len(msg3) != signature_size + KEY_CONFIRM_LENGTH:
        raise ValueError("MSG 3 has the wrong size")
    return msg3[:signature_size], msg3[signature_size:]


def build_verdict(accepted: bool, server_tag: bytes = b"") -> bytes:
    if accepted:
        if len(server_tag) != KEY_CONFIRM_LENGTH:
            raise ValueError("server confirmation tag must be 32 bytes")
        return AUTH_OK_TOKEN + server_tag
    return AUTH_FAIL_TOKEN
