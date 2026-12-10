"""HKDF-SHA256 (RFC 5869) session-key derivation and HMAC key confirmation, exactly as crypto_engine.py."""
from __future__ import annotations

import hashlib
import hmac

from vpn.core.config.protocol import KEY_DERIVATION_INFO
from vpn.core.fingerprint import fingerprint


class SessionKeys:
    """K_confirm and K_session of one handshake. repr() shows fingerprints only."""
    __slots__ = ("k_confirm", "k_session")

    def __init__(self, k_confirm: bytes, k_session: bytes):
        self.k_confirm = k_confirm
        self.k_session = k_session

    def __repr__(self) -> str:
        return f"<SessionKeys K_confirm {fingerprint(self.k_confirm)} K_session {fingerprint(self.k_session)}>"

    def __getstate__(self):
        raise TypeError("session keys cannot be pickled or copied")


def hkdf_salt(client_nonce: bytes, server_nonce: bytes) -> bytes:
    return hashlib.sha256(client_nonce + server_nonce).digest()


def derive_session_keys(shared_secret: bytes, client_nonce: bytes, server_nonce: bytes) -> SessionKeys:
    prk = hmac.new(hkdf_salt(client_nonce, server_nonce), shared_secret, hashlib.sha256).digest()
    t1 = hmac.new(prk, KEY_DERIVATION_INFO + b"\x01", hashlib.sha256).digest()
    t2 = hmac.new(prk, t1 + KEY_DERIVATION_INFO + b"\x02", hashlib.sha256).digest()
    return SessionKeys(t1, t2)


def confirmation_tag(k_confirm: bytes, role_label: bytes, transcript_digest: bytes) -> bytes:
    return hmac.new(k_confirm, role_label + transcript_digest, hashlib.sha256).digest()
