from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Optional

from vpn.core.config.protocol import REKEY_INFO, SA_BIND_LABEL
from vpn.core.events import Phase, Status
from vpn.core.fingerprint import fingerprint

from ..context import SessionContext


def handshake_hash(msg1: bytes, msg2: bytes, msg3: bytes, msg4: bytes, client_pk: bytes, gateway_pk: bytes) -> bytes:
    return hashlib.sha256(SA_BIND_LABEL + msg1 + msg2 + msg3 + msg4 + client_pk + gateway_pk).digest()


def _expand(prk: bytes, label: bytes) -> bytes:
    return hmac.new(prk, label + b"\x01", hashlib.sha256).digest()


class SecurityAssociation:
    """SPI, epoch and both direction keys of one SA. repr() shows the SPI and fingerprints only."""
    __slots__ = ("spi", "epoch", "k_c2s", "k_s2c")

    def __init__(self, spi: int, epoch: int, k_c2s: bytes, k_s2c: bytes):
        self.spi, self.epoch, self.k_c2s, self.k_s2c = spi, epoch, k_c2s, k_s2c

    @property
    def spi_hex(self) -> str:
        return f"0x{self.spi:08X}"

    def public_view(self) -> dict:
        return {"spi": self.spi_hex, "epoch": self.epoch,
                "k_c2s_fingerprint": fingerprint(self.k_c2s), "k_s2c_fingerprint": fingerprint(self.k_s2c)}

    def __repr__(self) -> str:
        return f"<SecurityAssociation SPI {self.spi_hex} epoch {self.epoch}>"

    def __getstate__(self):
        raise TypeError("a security association cannot be pickled or copied")


def derive_security_association(th: bytes, k_session: bytes, epoch: int) -> SecurityAssociation:
    if len(th) != 32 or len(k_session) != 32:
        raise ValueError("K_session and the handshake hash must be 32 bytes")
    prk = hmac.new(th, k_session, hashlib.sha256).digest()
    ep = struct.pack(">I", epoch)
    spi = struct.unpack(">I", _expand(prk, b"VPN-v1|SA|SPI" + ep)[:4])[0]
    return SecurityAssociation(spi, epoch, _expand(prk, b"VPN-v1|SA|C2S" + ep), _expand(prk, b"VPN-v1|SA|S2C" + ep))


def derive_rekeyed_session_key(old_k_session: bytes, shared_secret: bytes, epoch: int) -> bytes:
    prk = hmac.new(old_k_session, shared_secret, hashlib.sha256).digest()
    return hmac.new(prk, REKEY_INFO + struct.pack(">I", epoch) + b"\x01", hashlib.sha256).digest()


def report_installed(ctx: SessionContext, sa: SecurityAssociation, th: bytes,
                     replaced: Optional[SecurityAssociation] = None) -> None:
    details = dict(sa.public_view(), th_fingerprint=fingerprint(th), cipher="AES-256-GCM")
    if replaced is None:
        message = f"SA installed: SPI {sa.spi_hex}, epoch {sa.epoch} (AES-256-GCM, bound to TH)"
    else:
        message = f"SA replaced: SPI {replaced.spi_hex} -> {sa.spi_hex}, epoch {replaced.epoch} -> {sa.epoch}"
        details["previous_spi"] = replaced.spi_hex
    ctx.emit(Phase.SECURITY_ASSOCIATION, message, status=Status.OK, algorithm="AES-256-GCM", details=details)
