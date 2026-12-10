"""
The common interfaces every algorithm implements, and the description of a suite.

An algorithm is one file in vpn/algorithms/authentication/ or vpn/algorithms/key_exchange/ that
defines a module-level `ALGORITHM = MyAlgorithm()`. The registry finds it by itself.

The gateway is always the RESPONDER of the handshake (the ESP32 starts it), so the key exchange
interface is written from the gateway's side:
  * respond(client_share) -> (server_share, shared_secret)
      X25519:     make an ephemeral key pair, compute DH with the client's share
      ML-KEM-512: encapsulate to the client's encapsulation key (ct, K)
  * initiate() -> the device side. Used ONLY by automated tests (the dashboard never
    impersonates a device).
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional, Tuple

from ..fingerprint import fingerprint


class Role(str, Enum):
    AUTHENTICATION = "authentication"
    KEY_EXCHANGE = "key_exchange"


class Family(str, Enum):
    CLASSICAL = "classical"
    PQC = "pqc"


@dataclass(frozen=True)
class AlgorithmInfo:
    """Everything the Crypto Configuration page shows about an algorithm (all public facts)."""
    id: str                               # stable identifier, e.g. "ml-dsa-44"
    name: str                             # display name, e.g. "ML-DSA-44"
    role: Role
    family: Family
    standard: str                         # e.g. "NIST FIPS 204", "RFC 8032"
    security: str                         # e.g. "NIST security category 2", "~128-bit (classical)"
    nist_level: Optional[int]             # NIST PQC security category (PQC algorithms only)
    sizes: Tuple[Tuple[str, int], ...]    # (label, bytes), in display order
    library: str                          # implementation used by the gateway
    description: str = ""

    @property
    def quantum_safe(self) -> bool:
        return self.family is Family.PQC

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name, "role": self.role.value, "family": self.family.value,
            "standard": self.standard, "security": self.security, "nist_level": self.nist_level,
            "quantum_safe": self.quantum_safe,
            "sizes": [{"label": label, "bytes": n} for label, n in self.sizes],
            "library": self.library, "description": self.description,
        }


class Algorithm(ABC):
    info: AlgorithmInfo

    def availability(self) -> Tuple[bool, Optional[str]]:
        """(True, None) if usable right now; else (False, reason), e.g. a native library not built."""
        return True, None

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.info.id}>"


# ============================================================================ authentication
class SigningIdentity:
    """A key pair able to sign. The secret part stays inside the signer closure: it has no
    attribute, is not in repr(), and cannot be serialised by accident."""

    __slots__ = ("_public_key", "_signer", "algorithm_id")

    def __init__(self, algorithm_id: str, public_key: bytes, signer: Callable[[bytes], bytes]):
        self.algorithm_id = algorithm_id
        self._public_key = bytes(public_key)
        self._signer = signer

    @property
    def public_key(self) -> bytes:
        return self._public_key

    @property
    def public_key_fingerprint(self) -> str:
        return fingerprint(self._public_key)

    def sign(self, message: bytes) -> bytes:
        return self._signer(message)

    def __repr__(self) -> str:
        return f"<SigningIdentity {self.algorithm_id} public key {self.public_key_fingerprint}>"

    def __getstate__(self):
        raise TypeError("a SigningIdentity cannot be pickled or copied")


class SignatureAlgorithm(Algorithm):
    """Authentication: the gateway signs its transcript (MSG 2) and verifies the device's (MSG 3)."""
    public_key_size: int
    signature_size: int
    seed_size: int = 32

    @abstractmethod
    def identity_from_seed(self, seed: bytes) -> SigningIdentity:
        """Deterministic key pair from a 32-byte seed (how the gateway's identity is stored)."""

    @abstractmethod
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """True only for a valid signature. Never raises for malformed input: returns False."""

    def is_valid_public_key(self, public_key: bytes) -> bool:
        """Used when reading the allowlist. Subclasses may check more than the length."""
        return isinstance(public_key, (bytes, bytearray)) and len(public_key) == self.public_key_size


# ============================================================================ key exchange
class KeyExchangeError(ValueError):
    """The peer's key share was rejected (wrong length, low-order point, failed modulus check...)."""


class KeyExchangeResult:
    """Output of respond(): what goes on the wire, and the shared secret (kept out of repr)."""

    __slots__ = ("server_share", "shared_secret")

    def __init__(self, server_share: bytes, shared_secret: bytes):
        self.server_share = server_share
        self.shared_secret = shared_secret

    def __iter__(self):                    # allows: server_share, secret = kex.respond(share)
        return iter((self.server_share, self.shared_secret))

    def __repr__(self) -> str:
        return f"<KeyExchangeResult share {len(self.server_share)} B, secret {fingerprint(self.shared_secret)}>"


class ClientKeyExchange:
    """Device side of one exchange (tests only): the share to send and finish(server_share) -> secret."""

    __slots__ = ("client_share", "_finish")

    def __init__(self, client_share: bytes, finish: Callable[[bytes], bytes]):
        self.client_share = client_share
        self._finish = finish

    def finish(self, server_share: bytes) -> bytes:
        return self._finish(server_share)

    def __repr__(self) -> str:
        return f"<ClientKeyExchange share {len(self.client_share)} B>"


class KeyExchangeAlgorithm(Algorithm):
    """Ephemeral key exchange in MSG 1 / MSG 2, and again inside the tunnel for every rekey."""
    client_share_size: int      # what the device sends: X25519 public key / ML-KEM encapsulation key
    server_share_size: int      # what the gateway answers: X25519 public key / ML-KEM ciphertext
    shared_secret_size: int = 32

    @abstractmethod
    def respond(self, client_share: bytes) -> KeyExchangeResult:
        """Gateway side. Raises KeyExchangeError if client_share is rejected."""

    @abstractmethod
    def initiate(self) -> ClientKeyExchange:
        """Device side, for automated tests only."""


# ============================================================================ suites
@dataclass(frozen=True)
class Suite:
    """One selectable authentication + key exchange pair, identified on the wire by its suite ID
    (the 'Alg' byte of MSG 1). The ESP32 firmware for a suite is fixed at compile time."""
    id: int                    # suite ID byte, e.g. 0x01
    key: str                   # stable identifier, e.g. "classical"
    name: str                  # display name
    authentication: str        # AlgorithmInfo.id of the signature algorithm
    key_exchange: str          # AlgorithmInfo.id of the key exchange algorithm
    description: str = ""

    def to_dict(self) -> dict:
        return {"id": self.id, "id_hex": f"0x{self.id:02X}", "key": self.key, "name": self.name,
                "authentication": self.authentication, "key_exchange": self.key_exchange,
                "description": self.description}


@dataclass(frozen=True)
class MessageSizes:
    """Wire sizes of every protocol message for a suite, computed from its algorithms."""
    msg1_client_hello: int
    msg2_server_proof: int
    msg3_client_proof: int
    msg4_verdict: int
    rekey_request_frame: int
    rekey_response_frame: int

    @property
    def handshake_total(self) -> int:
        return self.msg1_client_hello + self.msg2_server_proof + self.msg3_client_proof + self.msg4_verdict

    def to_dict(self) -> dict:
        return {"msg1": self.msg1_client_hello, "msg2": self.msg2_server_proof,
                "msg3": self.msg3_client_proof, "msg4": self.msg4_verdict,
                "handshake_total": self.handshake_total,
                "rekey_req": self.rekey_request_frame, "rekey_resp": self.rekey_response_frame}
