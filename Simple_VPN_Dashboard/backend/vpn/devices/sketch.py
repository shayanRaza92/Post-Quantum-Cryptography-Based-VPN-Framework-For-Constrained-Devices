"""
Builds a TEMPORARY copy of an existing esp32_client sketch with a generated config.h.

The user's working copy of the sketch (including their config.h) is copied as it is; in the copy's
config.h only these values are replaced, and each replacement is checked:
  WIFI_SSID, WIFI_PASSWORD   from the local secret store (Settings)
  GATEWAY_IP, GATEWAY_PORT   detected laptop address, gateway port
  DEVICE_ID                  the board's fixed ID
  WIFI_AP_MODE               0 (station mode only)
  BENCHMARK_MODE             0 (normal VPN firmware)
The copy also checks that the sketch's suite byte matches and that its pinned gateway key is the
gateway's key, so a board is never flashed with firmware that cannot connect.
The temporary folder holds the Wi-Fi password, so it is private (0700) and deleted after the build.
"""
from __future__ import annotations

import re
import shutil
import tempfile
from pathlib import Path
from typing import Callable, Dict, Optional

from vpn.core.config.secrets import WifiCredentials

from .toolchain import SKETCH_DIRS


class SketchError(RuntimeError):
    pass


def _c_string(value: str) -> str:
    if any(c in value for c in '"\\\n\r\0'):
        raise SketchError("value contains a character that cannot go into config.h")
    return f'"{value}"'


def _sub_string_const(text: str, name: str, value: str, min_count: int = 1) -> str:
    pattern = re.compile(rf'(const\s+char\s*\*\s*const\s+{name}\s*=\s*)"[^"\n]*"(\s*;)')
    new, n = pattern.subn(lambda m: m.group(1) + _c_string(value) + m.group(2), text)
    if n < min_count:
        raise SketchError(f"config.h: {name} not found")
    return new


def _sub_define(text: str, name: str, value: int, required: bool) -> str:
    new, n = re.subn(rf"(#define\s+{name}\s+)\d+", lambda m: m.group(1) + str(value), text)
    if n == 0 and required:
        raise SketchError(f"config.h: #define {name} not found")
    return new


def parse_byte_array(text: str, name: str) -> bytes:
    m = re.search(rf"{name}\s*\[\s*\d+\s*\]\s*=\s*\{{(.*?)\}}", text, re.S)
    if not m:
        raise SketchError(f"config.h: {name} not found")
    body = re.sub(r"//[^\n]*|/\*.*?\*/", "", m.group(1), flags=re.S)
    return bytes(int(x, 0) for x in re.findall(r"0[xX][0-9a-fA-F]+|\d+", body))


def parse_number(text: str, name: str) -> int:
    m = re.search(rf"\b{name}\s*=\s*(0[xX][0-9a-fA-F]+|\d+)", text)
    if not m:
        raise SketchError(f"config.h: {name} not found")
    return int(m.group(1), 0)


def generate_config_h(original: str, *, suite_id: int, gateway_public_key: bytes, wifi: WifiCredentials,
                      gateway_ip: str, gateway_port: int, device_id: str, benchmark_mode: int = 0,
                      auto_ping_ms: Optional[int] = None) -> str:
    if parse_number(original, "ALGORITHM_ID") != suite_id:
        raise SketchError(f"the sketch is not suite 0x{suite_id:02X}")
    if parse_byte_array(original, "TRUSTED_GATEWAY_PUBLIC_KEY") != gateway_public_key:
        raise SketchError("the sketch's pinned gateway key is not this gateway's key")
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", gateway_ip):
        raise SketchError(f"invalid gateway IP {gateway_ip!r}")
    text = _sub_string_const(original, "WIFI_SSID", wifi.ssid)
    text = _sub_string_const(text, "WIFI_PASSWORD", wifi.password)
    text = _sub_string_const(text, "GATEWAY_IP", gateway_ip)
    text = _sub_string_const(text, "DEVICE_ID", device_id)
    text, n = re.subn(r"(const\s+uint16_t\s+GATEWAY_PORT\s*=\s*)\d+", lambda m: m.group(1) + str(gateway_port), text)
    if n != 1:
        raise SketchError("config.h: GATEWAY_PORT not found")
    text = _sub_define(text, "WIFI_AP_MODE", 0, required=False)
    text = _sub_define(text, "BENCHMARK_MODE", benchmark_mode, required=benchmark_mode != 0)
    if auto_ping_ms is not None:                 # the firmware's default (no define) is a ping every 1.5 s
        text = set_auto_ping(text, auto_ping_ms)
    return text


_PING_DEFINE = re.compile(r"^#define\s+AUTO_PING_INTERVAL_MS\s+\d+[^\n]*$", re.M)


def set_auto_ping(text: str, ms: int) -> str:
    """Sets (or adds, before the include guard's #endif) the boards' automatic-ping interval; 0 = off."""
    nl = "\r\n" if "\r\n" in text else "\n"
    line = f"#define AUTO_PING_INTERVAL_MS {int(ms)}   // automatic STATUS_PING; 0 = off (set by the dashboard)"
    if _PING_DEFINE.search(text):
        return _PING_DEFINE.sub(line, text, count=1)
    i = text.rfind("#endif")
    if i < 0:
        raise SketchError("config.h: include guard #endif not found")
    return text[:i] + line + nl + nl + text[i:]


def patch_ino_strings(text: str, values: dict) -> str:
    """Replaces `const char* NAME = "...";` values in a sketch (e.g. the C3 benchmark's Wi-Fi / laptop IP)."""
    for name, value in values.items():
        pattern = re.compile(rf'(const\s+char\s*\*\s*(?:const\s+)?{name}\s*=\s*)"[^"\n]*"(\s*;)')
        text, n = pattern.subn(lambda m: m.group(1) + _c_string(value) + m.group(2), text)
        if n != 1:
            raise SketchError(f"{name} not found in the sketch")
    return text


class SketchCopy:
    """A temporary private copy of any sketch folder, with optional per-file patches; deleted afterwards."""

    def __init__(self, source: Path, patches: Optional[Dict[str, Callable[[str], str]]] = None):
        self.source, self.patches, self.root = Path(source), patches or {}, None

    def __enter__(self) -> Path:
        self.root = Path(tempfile.mkdtemp(prefix="vpn-sketch-"))
        d = self.root / self.source.name
        shutil.copytree(self.source, d, ignore=shutil.ignore_patterns("build", ".*", "*.png", "*.pdf", "results", "graphs",
                                                                   "screenshots", "phase_a_isolated"))
        for name, fn in self.patches.items():
            (d / name).write_text(fn((d / name).read_text(encoding="utf-8")), encoding="utf-8", newline="")
        return d

    def __exit__(self, *exc):
        if self.root is not None:
            shutil.rmtree(self.root, ignore_errors=True)
        return False


class TemporarySketch:
    """with TemporarySketch(suite_key, **config) as sketch_dir: ...  (deleted afterwards)."""

    def __init__(self, suite_key: str, **config):
        self.source = SKETCH_DIRS[suite_key]
        self.config = config
        self.root = None

    def __enter__(self) -> Path:
        self.root = Path(tempfile.mkdtemp(prefix="vpn-sketch-"))      # mode 0700
        sketch_dir = self.root / self.source.name                     # folder name must match the .ino
        shutil.copytree(self.source, sketch_dir, ignore=shutil.ignore_patterns("build", ".*"))
        cfg = sketch_dir / "config.h"
        cfg.write_text(generate_config_h(cfg.read_text(encoding="utf-8"), **self.config), encoding="utf-8", newline="")
        return sketch_dir

    def __exit__(self, *exc):
        if self.root is not None:
            shutil.rmtree(self.root, ignore_errors=True)
        return False
