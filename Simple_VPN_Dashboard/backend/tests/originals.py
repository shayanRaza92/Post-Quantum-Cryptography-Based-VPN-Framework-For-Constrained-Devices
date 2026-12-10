"""Read-only helpers that pull reference values out of the ORIGINAL project files (never modified,
never imported): the ESP32 config.h files, secure_tunnel.py, and the known-answer vectors (REF)
of gateway_benchmark.py. Tests compare the dashboard against these, so the two cannot drift apart."""
import ast
import re
from functools import lru_cache
from pathlib import Path

from vpn.core.config.paths import REPO_ROOT

SKETCHES = {"classical": REPO_ROOT / "Non_PQC_VPN" / "esp32_client",
            "mlkem512": REPO_ROOT / "MLKEM512_VPN" / "esp32_client"}
GATEWAY_BENCHMARK = REPO_ROOT / "Benchmarking" / "4_whole_vpn" / "gateway_benchmark.py"
SECURE_TUNNEL = REPO_ROOT / "MLKEM512_VPN" / "laptop_server" / "secure_tunnel.py"


def module_literals(path: Path) -> dict:
    values = {}
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                values[node.targets[0].id] = ast.literal_eval(node.value)
            except ValueError:
                pass
    return values


@lru_cache(maxsize=None)
def known_answer_vectors() -> dict:
    """The REF dict of gateway_benchmark.py (kyber-py / dilithium-py reference values)."""
    return module_literals(GATEWAY_BENCHMARK)["REF"]


def config_h(suite_key: str) -> str:
    return (SKETCHES[suite_key] / "config.h").read_text(encoding="utf-8")


def pinned_gateway_public_key(suite_key: str) -> bytes:
    """TRUSTED_GATEWAY_PUBLIC_KEY[] from the board's config.h: the key every flashed board trusts."""
    m = re.search(r"TRUSTED_GATEWAY_PUBLIC_KEY\[\d+\]\s*=\s*\{([^}]*)\}", config_h(suite_key))
    assert m, f"TRUSTED_GATEWAY_PUBLIC_KEY not found in the {suite_key} config.h"
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9A-Fa-f]{2})", m.group(1)))


def config_h_number(suite_key: str, name: str) -> int:
    m = re.search(rf"\b{name}\s*=\s*(0[xX][0-9A-Fa-f]+|\d+)", config_h(suite_key))
    assert m, f"{name} not found in the {suite_key} config.h"
    return int(m.group(1), 0)
