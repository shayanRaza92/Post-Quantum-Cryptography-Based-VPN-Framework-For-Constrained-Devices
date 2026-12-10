"""The gateway's side of the key exchange in MSG 1 / MSG 2, reported as events."""
from __future__ import annotations

from vpn.core.events import Level, Phase, Status
from vpn.core.fingerprint import fingerprint
from vpn.core.registry import KeyExchangeAlgorithm, KeyExchangeError, KeyExchangeResult

from ..context import SessionContext, Stopwatch
from .derivation import SessionKeys, derive_session_keys


class KeyExchangeStep:
    def __init__(self, algorithm: KeyExchangeAlgorithm):
        self.algorithm = algorithm

    @property
    def name(self) -> str:
        return self.algorithm.info.name

    def respond(self, ctx: SessionContext, client_share: bytes) -> KeyExchangeResult:
        """X25519: fresh key pair + DH.  ML-KEM-512: encapsulate to the client's key.
        Raises KeyExchangeError (after reporting it) if the client's share is rejected."""
        with Stopwatch() as t:
            try:
                result = self.algorithm.respond(client_share)
            except KeyExchangeError as e:
                ctx.emit(Phase.KEY_EXCHANGE, f"{self.name}: client key share rejected ({e})",
                         level=Level.WARNING, status=Status.FAIL, algorithm=self.name,
                         bytes=len(client_share), details={"reason": str(e)})
                raise
        ctx.emit(Phase.KEY_EXCHANGE,
                 f"{self.name}: client share {len(client_share)} B -> server share "
                 f"{len(result.server_share)} B, shared secret computed",
                 status=Status.OK, algorithm=self.name, duration_ms=t.ms, bytes=len(result.server_share),
                 details={"client_share_bytes": len(client_share),
                          "server_share_bytes": len(result.server_share),
                          "client_share_fingerprint": fingerprint(client_share),
                          "server_share_fingerprint": fingerprint(result.server_share),
                          "shared_secret_fingerprint": fingerprint(result.shared_secret)})
        return result

    def derive(self, ctx: SessionContext, shared_secret: bytes, client_nonce: bytes,
               server_nonce: bytes) -> SessionKeys:
        with Stopwatch() as t:
            keys = derive_session_keys(shared_secret, client_nonce, server_nonce)
        ctx.emit(Phase.KEY_EXCHANGE, "HKDF-SHA256: K_confirm and K_session derived",
                 status=Status.OK, algorithm="HKDF-SHA256", duration_ms=t.ms,
                 details={"k_confirm_fingerprint": fingerprint(keys.k_confirm),
                          "k_session_fingerprint": fingerprint(keys.k_session)})
        return keys
