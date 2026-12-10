"""X25519 (RFC 7748): ephemeral key exchange in the classical suite (0x01), in MSG 1 / MSG 2 and
in every rekey. Gateway side as in Non_PQC_VPN/laptop_server/crypto_engine.py."""
from cryptography.hazmat.primitives.asymmetric import x25519

from vpn.core.registry import (AlgorithmInfo, ClientKeyExchange, Family, KeyExchangeAlgorithm,
                               KeyExchangeError, KeyExchangeResult, Role)


def _exchange(private_key: x25519.X25519PrivateKey, peer_share: bytes) -> bytes:
    try:
        return private_key.exchange(x25519.X25519PublicKey.from_public_bytes(bytes(peer_share)))
    except ValueError as e:                     # e.g. a low-order point gives an all-zero secret
        raise KeyExchangeError(f"X25519 rejected the peer share: {e}") from None


class X25519(KeyExchangeAlgorithm):
    info = AlgorithmInfo(
        id="x25519",
        name="X25519",
        role=Role.KEY_EXCHANGE,
        family=Family.CLASSICAL,
        standard="RFC 7748",
        security="~128-bit (classical); broken by a large quantum computer",
        nist_level=None,
        sizes=(("Public key share", 32), ("Shared secret", 32)),
        library="Python cryptography (OpenSSL) on the gateway; libsodium on the ESP32",
        description="Elliptic-curve Diffie-Hellman on Curve25519, new key pair for every exchange.",
    )
    client_share_size = 32
    server_share_size = 32

    def respond(self, client_share: bytes) -> KeyExchangeResult:
        if len(client_share) != self.client_share_size:
            raise KeyExchangeError(f"X25519 share must be {self.client_share_size} bytes, got {len(client_share)}")
        private_key = x25519.X25519PrivateKey.generate()
        secret = _exchange(private_key, client_share)
        return KeyExchangeResult(private_key.public_key().public_bytes_raw(), secret)

    def initiate(self) -> ClientKeyExchange:
        private_key = x25519.X25519PrivateKey.generate()
        return ClientKeyExchange(private_key.public_key().public_bytes_raw(),
                                 lambda server_share: _exchange(private_key, server_share))


ALGORITHM = X25519()
