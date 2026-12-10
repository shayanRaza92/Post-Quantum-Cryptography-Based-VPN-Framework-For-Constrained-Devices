"""
Builds and flashes one board. Order, so that a failure leaves the board as it was:
  1. build   the firmware from a temporary copy of the sketch (board untouched),
  2. check   the build's partition table is the one the backup plan assumes (board untouched),
  3. backup  the flash regions the upload will overwrite (read only; NVS with the identity seeds is skipped),
  4. upload  with arduino-cli; progress is reported as it goes.
Nothing is ever retried automatically. If the upload fails after writing started, the result says
so and the backup can be written back (a separate action the admin must confirm).
Tool output is masked (Wi-Fi name/password, hex) before it is shown.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

from vpn.core.config.secrets import WifiCredentials

from . import chip
from .sketch import TemporarySketch
from .toolchain import ESP32_FQBN, EXTRA_LIBRARIES, arduino_cli

FLASH_BAUD = 115200          # backup, upload and restore: 460800 proved unreliable with a CH340 board
EXPECTED_PARTITIONS = {"nvs": (0x9000, 0x5000), "otadata": (0xE000, 0x2000), "app0": (0x10000, 0x140000)}

Progress = Callable[[str, Optional[float], str], None]       # (stage, percent or None, masked line)


class FlashError(RuntimeError):
    pass


@dataclass
class FlashResult:
    ok: bool
    stage: str                          # build / check / backup / upload / done
    error: Optional[str] = None
    board_modified: bool = False        # True once the upload started writing
    backup: Optional[str] = None        # backup folder name (restorable)
    duration_s: float = 0.0
    app_bytes: Optional[int] = None
    output_tail: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _stream(cmd: List[str], mask: Callable[[str], str], on_line: Callable[[str], None], timeout: float) -> int:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    start = time.monotonic()
    for line in proc.stdout:
        on_line(mask(line.rstrip("\n")))
        if time.monotonic() - start > timeout:
            proc.kill()
            raise FlashError(f"{Path(cmd[0]).name} timed out after {timeout:.0f} s")
    return proc.wait()


def check_partitions(build_dir: Path) -> None:
    csv = build_dir / "partitions.csv"
    if not csv.exists():
        raise FlashError("the build has no partitions.csv; cannot plan a safe backup")
    found = {}
    for line in csv.read_text().splitlines():
        parts = [p.strip() for p in line.split("#")[0].split(",")]
        if len(parts) >= 5 and parts[0]:
            try:
                found[parts[0]] = (int(parts[3], 0), int(parts[4], 0))
            except ValueError:
                continue
    for name, expected in EXPECTED_PARTITIONS.items():
        if found.get(name) != expected:
            raise FlashError(f"unexpected partition layout ({name} = {found.get(name)}); not flashing")


class Flasher:
    def __init__(self, backup_root: Path, baud: int = FLASH_BAUD):
        self.backup_root = Path(backup_root)
        self.baud = baud

    def flash(self, *, port: str, mac: str, suite_key: str, device_id: str, wifi: WifiCredentials,
              gateway_ip: str, gateway_port: int, suite_id: int, gateway_public_key: bytes,
              mask: Callable[[str], str], progress: Progress, benchmark_mode: int = 0,
              auto_ping_ms: Optional[int] = None) -> FlashResult:
        """The VPN firmware of a suite, built from a temporary copy with the generated config.h."""
        sketch = TemporarySketch(suite_key, suite_id=suite_id, gateway_public_key=gateway_public_key, wifi=wifi,
                                 gateway_ip=gateway_ip, gateway_port=gateway_port, device_id=device_id,
                                 benchmark_mode=benchmark_mode, auto_ping_ms=auto_ping_ms)
        return self.flash_sketch(port=port, mac=mac, sketch=sketch, libraries=EXTRA_LIBRARIES[suite_key],
                                 label=f"the {suite_key} firmware for {device_id}", mask=mask, progress=progress)

    def flash_sketch(self, *, port: str, mac: str, sketch, libraries: List[Path], label: str,
                     mask: Callable[[str], str], progress: Progress) -> FlashResult:
        """Any sketch: `sketch` is a context manager giving a prepared temporary sketch folder."""
        t0 = time.monotonic()
        tail: List[str] = []
        result = FlashResult(ok=False, stage="build")

        def line(stage):
            def on_line(text):
                tail.append(text)
                del tail[:-40]
                progress(stage, chip.percent(text) if stage in ("backup", "upload") else None, text)
                if stage == "upload" and "Writing at" in text:
                    result.board_modified = True
            return on_line

        workdir = Path(tempfile.mkdtemp(prefix="vpn-build-"))   # holds a binary with the Wi-Fi password
        try:
            # 1. build -----------------------------------------------------------------------------
            progress("build", None, f"Building {label} (temporary copy)")
            build_dir = workdir / "build"
            libs = [a for lib in libraries for a in ("--libraries", str(lib))]
            with sketch as sketch_dir:
                rc = _stream([str(arduino_cli()), "compile", "--fqbn", ESP32_FQBN, *libs, "--build-path",
                              str(build_dir), str(sketch_dir)], mask, line("build"), timeout=900)
                if rc != 0:
                    raise FlashError("the firmware did not compile (board not touched): " + chip.error_line(tail))
                app = build_dir / f"{sketch_dir.name}.ino.bin"
                result.app_bytes = app.stat().st_size if app.exists() else None

                # 2. check -------------------------------------------------------------------------
                result.stage = "check"
                check_partitions(build_dir)

                # 3. backup ------------------------------------------------------------------------
                result.stage = "backup"
                name = f"{mac.replace(':', '')}-{time.strftime('%Y%m%d-%H%M%S')}"
                progress("backup", 0.0, "Backing up the current firmware (NVS not included)")
                try:
                    chip.backup_flash(port, self.backup_root / name, on_line=line("backup"), baud=self.baud)
                except chip.ChipError as e:
                    shutil.rmtree(self.backup_root / name, ignore_errors=True)
                    raise FlashError(f"could not back up the current firmware: {e} (board not changed)") from None
                result.backup = name

                # 4. upload ------------------------------------------------------------------------
                result.stage = "upload"
                progress("upload", 0.0, f"Flashing {port}")
                rc = _stream([str(arduino_cli()), "upload", "-p", port, "--fqbn", ESP32_FQBN,
                              "--board-options", f"UploadSpeed={self.baud}", "--input-dir", str(build_dir),
                              str(sketch_dir)], mask, line("upload"), timeout=600)
                if rc != 0:
                    raise FlashError(f"upload failed ({chip.error_line(tail)})" + (" after writing started: the previous firmware can be "
                                                        "restored from the backup" if result.board_modified
                                                        else " before anything was written (board not changed)"))
            result.ok, result.stage = True, "done"
            progress("done", 100.0, f"Flashed {label}")
        except (FlashError, chip.ChipError) as e:
            result.error = str(e)
        except Exception as e:                       # e.g. SketchError: nothing was touched yet
            result.error = f"{type(e).__name__}: {e}"
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
            result.duration_s = round(time.monotonic() - t0, 1)
            result.output_tail = tail[-20:]
        return result

    def backups_for(self, mac: str) -> List[str]:
        prefix = mac.replace(":", "")
        if not self.backup_root.exists():
            return []
        return sorted((p.name for p in self.backup_root.iterdir() if p.name.startswith(prefix + "-")), reverse=True)

    def restore(self, port: str, mac: str, backup: str, mask, progress: Progress) -> FlashResult:
        t0 = time.monotonic()
        if backup not in self.backups_for(mac):
            return FlashResult(False, "restore", error="no such backup for this board")
        files = sorted((self.backup_root / backup).glob("flash_0x*.bin"))
        result = FlashResult(False, "restore", backup=backup)
        try:
            chip.restore_flash(port, files, on_line=lambda t: progress("restore", chip.percent(t), mask(t)),
                               baud=self.baud)
            result.ok, result.stage = True, "done"
        except chip.ChipError as e:
            result.error = str(e)
            result.output_tail = [mask(l) for l in e.output.splitlines()[-20:]]
        result.duration_s = round(time.monotonic() - t0, 1)
        return result
