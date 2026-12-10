"""
SHA-256 fingerprints: the ONLY form in which a key, secret or long hash may leave the crypto code.

Events, the API and the dashboard never see raw key material. A fingerprint is the start of the
SHA-256 hash of the value, grouped for reading:

    fingerprint(k_session)   ->  "SHA256:3f9a:0c41:d2e8:77b0"

Two equal values have the same fingerprint, so the dashboard can still show that both sides
derived the same key, or that a board's public key changed. The fingerprint cannot be turned
back into the value. Its 64 bits are far too few to search a 256-bit key space.
"""
import hashlib
import re

PREFIX = "SHA256:"
DEFAULT_HEX_CHARS = 16   # 64 bits: enough to tell keys apart at a glance, never enough to recover one
GROUP = 4

_FINGERPRINT_RE = re.compile(r"^SHA256:[0-9a-f]{4}(:[0-9a-f]{4}){1,15}$")


def fingerprint(data, hex_chars: int = DEFAULT_HEX_CHARS) -> str:
    """Returns "SHA256:xxxx:xxxx:..." for bytes-like data (hex_chars: 8-64, a multiple of 4)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"fingerprint() needs bytes, got {type(data).__name__}")
    if not 8 <= hex_chars <= 64 or hex_chars % GROUP:
        raise ValueError("hex_chars must be 8..64 and a multiple of 4")
    digest = hashlib.sha256(bytes(data)).hexdigest()[:hex_chars]
    return PREFIX + ":".join(digest[i:i + GROUP] for i in range(0, hex_chars, GROUP))


def is_fingerprint(value) -> bool:
    return isinstance(value, str) and bool(_FINGERPRINT_RE.match(value))
