"""Quick self-check of the native ML-KEM-512 library (run from backend/, used by setup.sh and
run.sh --check): one key generation, encapsulation and decapsulation must agree on the secret."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vpn.algorithms.key_exchange.ml_kem_512 import CT, EK, MLKEM512  # noqa: E402

kem = MLKEM512()
ok, why = kem.availability()
if not ok:
    print(f"[FAIL] ML-KEM-512 library not loadable: {why}")
    sys.exit(1)
for _ in range(3):
    client = kem.initiate()
    result = kem.respond(client.client_share)
    if len(client.client_share) != EK or len(result.server_share) != CT \
            or client.finish(result.server_share) != result.shared_secret:
        print("[FAIL] ML-KEM-512 encapsulate/decapsulate round trip")
        sys.exit(1)
print(f"[PASS] ML-KEM-512 round trip (ek {EK} B, ciphertext {CT} B)")
