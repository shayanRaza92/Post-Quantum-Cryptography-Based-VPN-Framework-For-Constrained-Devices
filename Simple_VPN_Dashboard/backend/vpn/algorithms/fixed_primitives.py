"""Primitives used by every suite. Shown on the Crypto Configuration page as fixed (not selectable)."""
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class FixedPrimitive:
    name: str
    used_for: str
    standard: str
    parameters: str

    def to_dict(self) -> dict:
        return asdict(self)


FIXED_PRIMITIVES = (
    FixedPrimitive("AES-256-GCM", "Encrypting and authenticating every tunnel frame (phases 3-4)",
                   "NIST SP 800-38D", "256-bit key per direction, 96-bit nonce (direction || sequence), 128-bit tag"),
    FixedPrimitive("HKDF-SHA256", "Deriving K_confirm, K_session, the SA keys and rekeyed keys",
                   "RFC 5869", "SHA-256, 32-byte outputs"),
    FixedPrimitive("HMAC-SHA256", "Key confirmation tags in MSG 3 and MSG 4",
                   "RFC 2104 / FIPS 198-1", "32-byte tag, constant-time comparison"),
    FixedPrimitive("SHA-256", "Transcript hashes (signed in MSG 2 / MSG 3) and the handshake hash TH",
                   "FIPS 180-4", "32-byte digest"),
)
