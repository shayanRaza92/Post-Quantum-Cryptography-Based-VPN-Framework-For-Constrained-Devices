"""
The two VPN modes the dashboard runs. Each suite ID is the 'Alg' byte of MSG 1 and is compiled into the
ESP32 firmware, so a board runs one mode at a time (switching = flashing the other firmware).

Both modes sign with Ed25519 and encrypt with AES-256-GCM; only the key agreement differs.
The full post-quantum VPN (ML-DSA-44 signatures, PQC_VPN/) is not part of this dashboard.
"""
from vpn.core.registry import Suite

SUITES = (
    Suite(
        id=0x01,
        key="classical",
        name="Classical",
        authentication="ed25519",
        key_exchange="x25519",
        description="Ed25519 + X25519 + HKDF-SHA256 + AES-256-GCM (Non_PQC_VPN)",
    ),
    Suite(
        id=0x02,
        key="mlkem512",
        name="ML-KEM-512",
        authentication="ed25519",
        key_exchange="ml-kem-512",
        description="Ed25519 + ML-KEM-512 + HKDF-SHA256 + AES-256-GCM (MLKEM512_VPN)",
    ),
)
