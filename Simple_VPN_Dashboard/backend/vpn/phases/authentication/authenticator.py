"""The gateway's authentication steps of one handshake, reported as events (fingerprints only)."""
from __future__ import annotations

from typing import Optional

from vpn.core.events import Level, Phase, Status
from vpn.core.fingerprint import fingerprint
from vpn.core.registry import SignatureAlgorithm, SigningIdentity

from ..context import SessionContext, Stopwatch
from .allowlist import DeviceAllowlist


class Authenticator:
    def __init__(self, algorithm: SignatureAlgorithm, identity: SigningIdentity, allowlist: DeviceAllowlist):
        if identity.algorithm_id != algorithm.info.id:
            raise ValueError("the gateway identity does not belong to this signature algorithm")
        self.algorithm = algorithm
        self.identity = identity
        self.allowlist = allowlist

    @property
    def name(self) -> str:
        return self.algorithm.info.name

    @property
    def gateway_public_key(self) -> bytes:
        return self.identity.public_key

    def lookup(self, ctx: SessionContext, device_id: str) -> Optional[bytes]:
        """Step 4 of the diagram: look the device up in the allowlist. None = reject (no verdict is sent)."""
        if self.allowlist.is_blocked(device_id):
            ctx.emit(Phase.AUTHENTICATION, f"Device '{device_id}' is blocked: connection refused",
                     level=Level.WARNING, status=Status.FAIL, algorithm=self.name, details={"reason": "blocked"})
            return None
        key = self.allowlist.public_key(device_id)
        if key is None:
            ctx.emit(Phase.AUTHENTICATION, f"Device '{device_id}' is not registered: connection refused",
                     level=Level.WARNING, status=Status.FAIL, algorithm=self.name, details={"reason": "unregistered"})
            return None
        ctx.emit(Phase.AUTHENTICATION, f"Device '{device_id}' found in the allowlist",
                 status=Status.OK, algorithm=self.name,
                 details={"public_key_fingerprint": fingerprint(key), "public_key_bytes": len(key)})
        return key

    def sign(self, ctx: SessionContext, transcript_digest: bytes) -> bytes:
        """The gateway signs H_srv with its identity key (MSG 2)."""
        with Stopwatch() as t:
            signature = self.identity.sign(transcript_digest)
        ctx.emit(Phase.AUTHENTICATION, f"Gateway signed H_srv with {self.name} ({len(signature)} B)",
                 status=Status.OK, algorithm=self.name, duration_ms=t.ms, bytes=len(signature),
                 details={"h_srv_fingerprint": fingerprint(transcript_digest),
                          "gateway_public_key_fingerprint": self.identity.public_key_fingerprint})
        return signature

    def verify_device(self, ctx: SessionContext, public_key: bytes, transcript_digest: bytes,
                      signature: bytes) -> bool:
        """The device's signature over H_cli (MSG 3), checked with its registered key."""
        with Stopwatch() as t:
            valid = self.algorithm.verify(public_key, transcript_digest, signature)
        ctx.emit(Phase.AUTHENTICATION,
                 f"Device signature over H_cli {'VALID' if valid else 'INVALID'} ({self.name})",
                 level=Level.INFO if valid else Level.WARNING, status=Status.OK if valid else Status.FAIL,
                 algorithm=self.name, duration_ms=t.ms, bytes=len(signature),
                 details={"h_cli_fingerprint": fingerprint(transcript_digest),
                          "device_public_key_fingerprint": fingerprint(public_key)})
        return valid
