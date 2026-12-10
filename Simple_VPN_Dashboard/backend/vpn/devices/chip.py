"""
Direct chip access through the esp32 core's esptool: read the MAC (resets the board, writes
nothing), back up the flash regions an upload overwrites, and restore them.

Regions an Arduino upload writes on the classic ESP32 (default partition table):
  0x1000 bootloader, 0x8000 partition table, 0xE000 boot_app0 (otadata), 0x10000 application.
The backup covers [0x0, 0x9000) and [0xE000, 0x150000) and deliberately SKIPS the NVS partition
(0x9000-0xE000), which holds the boards' identity seeds: those never leave the board.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from .toolchain import esptool

BACKUP_REGIONS: List[Tuple[int, int]] = [(0x0, 0x9000), (0xE000, 0x150000 - 0xE000)]
_MAC = re.compile(r"MAC:\s*((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})")
_CHIP = re.compile(r"Chip (?:is|type:)\s*([^\n(]+)")
_PERCENT = re.compile(r"(\d{1,3}(?:\.\d+)?)\s?%")


class ChipError(RuntimeError):
    def __init__(self, message: str, output: str = ""):
        super().__init__(message)
        self.output = output


@dataclass(frozen=True)
class ChipInfo:
    mac: str           # lower case, colon separated
    chip: str


def _run(args: List[str], timeout: float, on_line: Optional[Callable[[str], None]] = None) -> str:
    proc = subprocess.Popen([str(esptool())] + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, bufsize=1)
    lines = []
    try:
        for line in proc.stdout:
            lines.append(line.rstrip("\n"))
            if on_line:
                on_line(line.rstrip("\n"))
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise ChipError("esptool timed out", "\n".join(lines)) from None
    out = "\n".join(lines)
    if proc.returncode != 0:
        raise ChipError(error_line(lines), out)
    return out


def error_line(lines: List[str]) -> str:
    """The most informative line of failed tool output (not just the last one)."""
    for marker in ("A fatal error occurred", "Error", "error:", "Exception", "Failed", "failed"):
        for l in reversed(lines):
            if marker in l:
                return l.strip()[:300]
    return next((l.strip() for l in reversed(lines) if l.strip()), "esptool failed")[:300]


def parse_chip_info(output: str) -> ChipInfo:
    mac = _MAC.search(output)
    if not mac:
        raise ChipError("no MAC address in the esptool output", output)
    chip = _CHIP.search(output)
    return ChipInfo(mac.group(1).lower(), chip.group(1).strip() if chip else "ESP32")


def read_mac(port: str, timeout: float = 30.0) -> ChipInfo:
    return parse_chip_info(_run(["--port", port, "read-mac"], timeout))


def percent(line: str) -> Optional[float]:
    m = _PERCENT.search(line)
    return float(m.group(1)) if m else None


def backup_flash(port: str, directory: Path, on_line=None, baud: int = 115200) -> List[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    files = []
    for offset, size in BACKUP_REGIONS:
        path = directory / f"flash_0x{offset:06X}_0x{size:06X}.bin"
        _run(["--port", port, "--baud", str(baud), "read-flash", hex(offset), hex(size), str(path)], 300, on_line)
        if path.stat().st_size != size:
            raise ChipError(f"backup of 0x{offset:X} is incomplete")
        files.append(path)
    return files


def restore_flash(port: str, files: List[Path], on_line=None, baud: int = 115200) -> None:
    args = ["--port", port, "--baud", str(baud), "write-flash"]
    for path in files:
        offset = int(re.search(r"flash_0x([0-9A-F]+)_", path.name).group(1), 16)
        args += [hex(offset), str(path)]
    _run(args, 300, on_line)
