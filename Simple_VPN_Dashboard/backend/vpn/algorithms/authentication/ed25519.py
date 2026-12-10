"""Ed25519 (RFC 8032): authentication in the classical suite (0x01).
Gateway side as in Non_PQC_VPN/laptop_server/crypto_engine.py (Python `cryptography`)."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from vpn.core.registry import AlgorithmInfo, Family, Role, SignatureAlgorithm, SigningIdentity


class Ed25519(SignatureAlgorithm):
    info = AlgorithmInfo(
        id="ed25519",
        name="Ed25519",
        role=Role.AUTHENTICATION,
        family=Family.CLASSICAL,
        standard="RFC 8032",
        security="~128-bit (classical); broken by a large quantum computer",
        nist_level=None,
        sizes=(("Public key", 32), ("Secret key (seed)", 32), ("Signature", 64)),
        library="Python cryptography (OpenSSL) on the gateway; libsodium on the ESP32",
        description="Edwards-curve signatures over Curve25519. Deterministic, constant time.",
    )
    public_key_size = 32
    signature_size = 64

    def identity_from_seed(self, seed: bytes) -> SigningIdentity:
        if len(seed) != self.seed_size:
            raise ValueError(f"Ed25519 seed must be {self.seed_size} bytes")
        private_key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(seed))
        return SigningIdentity(self.info.id, private_key.public_key().public_bytes_raw(), private_key.sign)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != self.public_key_size or len(signature) != self.signature_size:
            return False
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(bytes(public_key)).verify(bytes(signature), bytes(message))
            return True
        except (InvalidSignature, ValueError):
            return False


ALGORITHM = Ed25519()
