"""
Writes an original gateway's authorized_devices.json, as approved:
  * a timestamped backup is made before every change (restorable from the dashboard),
  * the write is atomic (temp file in the same folder + fsync + rename), so a crash cannot corrupt it,
  * the existing JSON layout is kept: key order, indentation, hex case, final newline, file mode,
  * the caller records every change in the audit log (provisioning.py).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from vpn.core.config import data_dir

_BACKUP_NAME = re.compile(r"^authorized_devices\.(\d{8}-\d{6}-\d{6})\.json$")


class AllowlistFileError(RuntimeError):
    pass


@dataclass(frozen=True)
class Layout:
    indent: int
    newline_at_end: bool
    uppercase: bool


def detect_layout(text: str) -> Layout:
    m = re.search(r'\n([ \t]+)"', text)
    indent = len(m.group(1).expandtabs(4)) if m else 2
    hex_values = re.findall(r':\s*"([0-9A-Fa-f]{16,})"', text)
    uppercase = not hex_values or any(c.isupper() for v in hex_values for c in v if c.isalpha())
    return Layout(indent, text.endswith("\n"), uppercase)


def render(entries: Dict[str, str], layout: Layout) -> str:
    text = json.dumps(entries, indent=layout.indent, ensure_ascii=False)
    return text + ("\n" if layout.newline_at_end else "")


class AllowlistFile:
    def __init__(self, path: Path, suite_key: str, backup_dir: Optional[Path] = None):
        self.path = Path(path)
        self.suite_key = suite_key
        self.backup_dir = Path(backup_dir or data_dir() / "backups" / "allowlists" / suite_key)
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ reading
    def read(self) -> Dict[str, str]:
        """All entries in file order (comments starting with '_' included), values as written."""
        if not self.path.exists():
            return {}
        data = json.loads(self.path.read_text())
        if not isinstance(data, dict):
            raise AllowlistFileError(f"{self.path} is not a JSON object")
        return data

    def _layout(self) -> Layout:
        return detect_layout(self.path.read_text()) if self.path.exists() else Layout(2, True, True)

    # ------------------------------------------------------------------ backups
    def backup(self) -> Optional[Path]:
        if not self.path.exists():
            return None
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.backup_dir, 0o700)
        while True:
            stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{int(time.time() * 1e6) % 1_000_000:06d}"
            target = self.backup_dir / f"authorized_devices.{stamp}.json"
            if not target.exists():
                break
        shutil.copy2(self.path, target)
        return target

    def backups(self) -> List[dict]:
        if not self.backup_dir.exists():
            return []
        out = []
        for p in sorted(self.backup_dir.iterdir(), reverse=True):
            m = _BACKUP_NAME.match(p.name)
            if m:
                try:
                    devices = sorted(k for k in json.loads(p.read_text()) if not k.startswith("_"))
                except (OSError, ValueError):
                    devices = None
                out.append({"name": p.name, "created": m.group(1), "bytes": p.stat().st_size,
                            "devices": devices})
        return out

    # ------------------------------------------------------------------ writing
    def _atomic_write(self, text: str) -> None:
        mode = (self.path.stat().st_mode & 0o777) if self.path.exists() else 0o644
        fd, tmp = tempfile.mkstemp(prefix=".authorized_devices.", suffix=".tmp", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:      # keep LF on Windows too
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, mode)
            os.replace(tmp, self.path)
            if os.name != "nt":                      # Windows cannot open a directory to fsync it
                dir_fd = os.open(self.path.parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def set_key(self, device_id: str, public_key: bytes, backup: bool = True) -> dict:
        """Adds or replaces one entry (an existing entry keeps its position). Backs up first unless the
        caller already did. Returns {"backup": path or None, "previous": old value or None}."""
        with self._lock:
            entries, layout = self.read(), self._layout()
            value = public_key.hex().upper() if layout.uppercase else public_key.hex()
            previous = entries.get(device_id)
            backup = self.backup() if backup else None
            entries[device_id] = value
            self._atomic_write(render(entries, layout))
            return {"backup": backup, "previous": previous}

    def remove(self, device_id: str, backup: bool = True) -> dict:
        with self._lock:
            entries, layout = self.read(), self._layout()
            if device_id not in entries:
                raise AllowlistFileError(f"{device_id} is not in {self.path.name}")
            backup = self.backup() if backup else None
            previous = entries.pop(device_id)
            self._atomic_write(render(entries, layout))
            return {"backup": backup, "previous": previous}

    def restore(self, backup_name: str) -> dict:
        """Puts a backup back (the current file is backed up first, so a restore can be undone)."""
        if not _BACKUP_NAME.match(backup_name):
            raise AllowlistFileError("unknown backup")
        source = self.backup_dir / backup_name
        if not source.is_file():
            raise AllowlistFileError("unknown backup")
        text = source.read_text()
        data = json.loads(text)
        if not isinstance(data, dict):
            raise AllowlistFileError("the backup is not a JSON object")
        with self._lock:
            current_backup = self.backup()
            self._atomic_write(text)
        return {"backup": current_backup, "restored": backup_name}
