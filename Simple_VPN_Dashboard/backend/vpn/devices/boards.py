"""
Fixed device IDs: each board (by MAC address) gets one ID, esp32-01, esp32-02, ..., kept across
suite switches and USB ports. Stored in <data dir>/boards.json (git-ignored).
"""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from typing import Dict, Iterable, Optional

from vpn.core.config import data_dir
from vpn.core.config.store import write_private_json

_MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_ID = re.compile(r"^[a-zA-Z0-9_-]{1,16}$")


def normalise_mac(mac: str) -> str:
    m = mac.strip().lower().replace("-", ":")
    if not _MAC.match(m):
        raise ValueError(f"not a MAC address: {mac!r}")
    return m


class BoardRegistry:
    def __init__(self, path: Optional[Path] = None):
        self.path = Path(path or data_dir() / "boards.json")
        self._lock = threading.Lock()

    def _load(self) -> Dict[str, dict]:
        if not self.path.exists():
            return {}
        return json.loads(self.path.read_text()).get("boards", {})

    def boards(self) -> Dict[str, dict]:
        with self._lock:
            return self._load()

    def device_id(self, mac: str) -> Optional[str]:
        return self.boards().get(normalise_mac(mac), {}).get("device_id")

    def assign(self, mac: str, preferred: Optional[str] = None, reserved: Iterable[str] = (),
               chip: str = "ESP32") -> str:
        """The board's fixed ID; a new board gets `preferred` if no other board has it, else the
        lowest free esp32-NN that is neither taken by another board nor in `reserved`."""
        mac = normalise_mac(mac)
        with self._lock:
            boards = self._load()
            if mac in boards:
                return boards[mac]["device_id"]
            taken = {b["device_id"] for b in boards.values()}
            if preferred and _ID.match(preferred) and preferred not in taken:
                device_id = preferred
            else:
                blocked = taken | set(reserved)
                n = 1
                while f"esp32-{n:02d}" in blocked:
                    n += 1
                device_id = f"esp32-{n:02d}"
            boards[mac] = {"device_id": device_id, "chip": chip, "first_seen": time.time()}
            write_private_json(self.path, {"boards": boards})
            return device_id

    def reassign(self, mac: str, device_id: str) -> str:
        """Admin action: give a known board another ID (refused if another board has it)."""
        mac = normalise_mac(mac)
        if not _ID.match(device_id):
            raise ValueError("device ID must be 1-16 characters of a-z, A-Z, 0-9, '_' or '-'")
        with self._lock:
            boards = self._load()
            if mac not in boards:
                raise KeyError(mac)
            owner = next((m for m, b in boards.items() if b["device_id"] == device_id), None)
            if owner not in (None, mac):
                raise ValueError(f"{device_id} belongs to another board ({owner})")
            boards[mac]["device_id"] = device_id
            write_private_json(self.path, {"boards": boards})
            return device_id

    def mac_for(self, device_id: str) -> Optional[str]:
        return next((m for m, b in self.boards().items() if b["device_id"] == device_id), None)
