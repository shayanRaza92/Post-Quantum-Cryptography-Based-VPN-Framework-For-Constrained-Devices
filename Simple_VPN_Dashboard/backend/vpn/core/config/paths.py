"""Filesystem locations. DATA_DIR holds everything local to this machine (config, secrets,
database): it is git-ignored and can be moved with VPN_DASHBOARD_DATA_DIR."""
import os
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[3]          # vpn/core/config/paths.py -> backend/
DASHBOARD_DIR = BACKEND_DIR.parent
REPO_ROOT = DASHBOARD_DIR.parent


def data_dir() -> Path:
    """Read at call time so tests (and a second instance) can point it elsewhere."""
    return Path(os.environ.get("VPN_DASHBOARD_DATA_DIR", BACKEND_DIR / "data"))


# The original gateways: their allowlist files and identity seed are used; their code is not changed.
ORIGINAL_GATEWAY_DIRS = {
    "classical": REPO_ROOT / "Non_PQC_VPN" / "laptop_server",
    "mlkem512": REPO_ROOT / "MLKEM512_VPN" / "laptop_server",
}
