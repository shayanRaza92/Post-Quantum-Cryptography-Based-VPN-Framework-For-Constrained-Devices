"""
Registered devices (device ID -> public key) read from an authorized_devices.json file, with the
same rules as the original DeviceAllowlist:
  * keys starting with "_" are comments and are skipped,
  * an entry whose key is not valid hex or has the wrong length is skipped,
  * the parsed file is cached and only re-read when its modification time changes,
  * a broken file (mid-edit, JSON typo) keeps the last good allowlist, so it can never revoke every
    connected device at once.
On top of that: a block list (key revocation from the dashboard) and duplicate-key detection.
"""
from __future__ import annotations

import json
import threading
from collections import defaultdict
from pathlib import Path
from typing import Callable, Dict, List, Optional

from vpn.core.events import EventBus, Level, Phase, Status
from vpn.core.registry import SignatureAlgorithm


class DeviceAllowlist:
    def __init__(self, path: Path, algorithm: SignatureAlgorithm, bus: Optional[EventBus] = None,
                 is_blocked: Optional[Callable[[str], bool]] = None):
        self.path = Path(path)
        self.algorithm = algorithm
        self._bus = bus
        self._is_blocked = is_blocked or (lambda device_id: False)
        self._lock = threading.Lock()
        self._cache: Dict[str, bytes] = {}
        self._cache_raw: Optional[bytes] = None   # file contents the cache was parsed from
        self._bad_raw: Optional[bytes] = None

    # ------------------------------------------------------------------ reading
    def load(self) -> Dict[str, bytes]:
        """{device_id: public key}, parsed again only if the file's contents changed. (Contents, not
        mtime: on Windows two quick writes can share one timestamp. The file is a few hundred bytes.)"""
        if not self.path.exists():
            return {}
        with self._lock:
            try:
                raw = self.path.read_bytes()
            except OSError:
                return {}
            if self._cache_raw != raw:
                devices = self._read(raw, report=(raw != self._bad_raw))
                if devices is None:
                    self._bad_raw = raw              # report each broken version of the file once
                    return dict(self._cache)
                self._cache, self._cache_raw = devices, raw
            return dict(self._cache)

    def _read(self, raw: bytes, report: bool) -> Optional[Dict[str, bytes]]:
        try:
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("top level is not a JSON object")
        except (OSError, ValueError) as e:
            if report:
                self._emit(f"Allowlist {self.path.name} could not be read ({type(e).__name__}); "
                           "keeping the last good copy", Level.ERROR, Status.FAIL, {"file": str(self.path)})
            return None
        devices = {}
        for device_id, hex_key in data.items():
            if device_id.startswith("_"):
                continue
            try:
                key = bytes.fromhex(str(hex_key).strip())
            except ValueError:
                self._emit(f"Allowlist: skipping '{device_id}' (key is not hex)", Level.WARNING, Status.FAIL,
                           {"device": device_id})
                continue
            if not self.algorithm.is_valid_public_key(key):
                self._emit(f"Allowlist: skipping '{device_id}' (expected a {self.algorithm.public_key_size} B "
                           f"{self.algorithm.info.name} public key, got {len(key)} B)", Level.WARNING, Status.FAIL,
                           {"device": device_id, "key_bytes": len(key)})
                continue
            devices[device_id] = key
        return devices

    def _emit(self, message, level, status, details):
        if self._bus is not None:
            self._bus.emit(Phase.AUTHENTICATION, message, level=level, status=status,
                           algorithm=self.algorithm.info.name, details=details)

    # ------------------------------------------------------------------ queries
    def is_blocked(self, device_id: str) -> bool:
        return bool(self._is_blocked(device_id))

    def public_key(self, device_id: str) -> Optional[bytes]:
        """The registered key, or None if the device is not registered or is blocked."""
        if self.is_blocked(device_id):
            return None
        return self.load().get(device_id)

    def duplicate_keys(self) -> List[List[str]]:
        """Groups of device IDs that share one public key (each group sorted)."""
        groups: Dict[bytes, List[str]] = defaultdict(list)
        for device_id, key in self.load().items():
            groups[key].append(device_id)
        return sorted(sorted(ids) for ids in groups.values() if len(ids) > 1)
