"""Locates the Arduino IDE's bundled arduino-cli and the esptool of the installed esp32 core
(same search order as vpn_dashboard/scripts/env.sh). Nothing is installed here."""
from __future__ import annotations

import os
import platform
import re
import shutil
from functools import lru_cache
from pathlib import Path
from typing import Optional

from vpn.core.config import REPO_ROOT

ESP32_FQBN = "esp32:esp32:esp32"
ESP32_CORE_VERSION = "3.3.12"
SKETCH_DIRS = {"classical": REPO_ROOT / "Non_PQC_VPN" / "esp32_client",
               "mlkem512": REPO_ROOT / "MLKEM512_VPN" / "esp32_client"}
# The ML-KEM-512 firmware uses the MLKEM512 Arduino library in place (not copied).
EXTRA_LIBRARIES = {"classical": [], "mlkem512": [REPO_ROOT / "PQC_VPN" / "arduino_libraries"]}
_SYSTEM = platform.system()
_IDE_CLIS = (
    Path("/Applications/Arduino IDE.app/Contents/Resources/app/lib/backend/resources/arduino-cli"),
    Path("/opt/arduino-ide/resources/app/lib/backend/resources/arduino-cli"),
    Path(os.environ.get("LOCALAPPDATA", "C:/")) / "Programs" / "Arduino IDE" / "resources" / "app" / "lib"
    / "backend" / "resources" / "arduino-cli.exe",
)


class ToolchainError(RuntimeError):
    pass


@lru_cache(maxsize=1)
def arduino_cli() -> Path:
    env = os.environ.get("VPN_ARDUINO_CLI")
    for candidate in (env, shutil.which("arduino-cli"), *map(str, _IDE_CLIS)):
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return Path(candidate)
    raise ToolchainError("arduino-cli not found (install the Arduino IDE 2, or set VPN_ARDUINO_CLI)")


def _arduino_data_dir() -> Path:
    home = Path.home()
    if _SYSTEM == "Darwin":
        return home / "Library" / "Arduino15"
    if _SYSTEM == "Windows":
        return Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local")) / "Arduino15"
    return home / ".arduino15"


def _version_key(p: Path):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.\-]", p.name)]


@lru_cache(maxsize=1)
def esptool() -> Path:
    """The newest esptool bundled with the esp32 core."""
    env = os.environ.get("VPN_ESPTOOL")
    if env and Path(env).is_file():
        return Path(env)
    base = _arduino_data_dir() / "packages" / "esp32" / "tools" / "esptool_py"
    exe = "esptool.exe" if _SYSTEM == "Windows" else "esptool"
    versions = sorted((d for d in base.glob("*") if (d / exe).is_file()), key=_version_key)
    if not versions:
        raise ToolchainError(f"esptool not found under {base} (install the esp32:esp32 core with setup.sh)")
    return versions[-1] / exe


def available() -> dict:
    out = {}
    for name, fn in (("arduino_cli", arduino_cli), ("esptool", esptool)):
        try:
            out[name] = str(fn())
        except ToolchainError as e:
            out[name] = None
            out[f"{name}_error"] = str(e)
    return out
