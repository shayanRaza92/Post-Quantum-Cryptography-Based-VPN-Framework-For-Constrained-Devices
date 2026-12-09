#!/usr/bin/env python3
"""Copies OpenVPN's sources into the Arduino sketch, and optionally builds it.

  python prepare_sketch.py <openvpn-2.7.10 tree>            # then press Verify in the Arduino IDE
  python prepare_sketch.py <tree> --compile [--cli <arduino-cli.exe>]

The tree is the one ../get_openvpn_source.sh makes (checksum-verified, configured).
The copy (openvpn_on_arduino/src/, GPL-2.0) is gitignored: it can always be regenerated.
OpenVPN is copied with its mbedTLS configuration (config_mbedtls.h -> config.h),
because mbedTLS is the TLS library the ESP32 ships.

--compile runs the same build the IDE's Verify button runs (the arduino-cli bundled
with the IDE, board esp32:esp32:esp32, the IDE's default arduino-esp32 core), twice:
  1) exactly what the IDE does
  2) plus the options OpenVPN's own Makefile passes (-DHAVE_CONFIG_H and the include
     folders src/openvpn, src/compat, include); a platform.local.txt edit would do this
and saves each full output to arduino_compile_<n>_*.log.
"""
import argparse
import os
import re
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKETCH = HERE / "openvpn_on_arduino"
DEST = SKETCH / "src"
IDE_CLI = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Arduino IDE" / "resources" / "app" / \
    "lib" / "backend" / "resources" / "arduino-cli.exe"
PARTS = ("src/openvpn", "src/compat", "include")


def copy_sources(tree):
    tree = Path(tree)
    if not (tree / "src" / "openvpn").exists() or not (tree / "config_mbedtls.h").exists():
        raise SystemExit(f"{tree.resolve()} is not a configured openvpn-2.7.10 tree.\n"
                         "Pass the folder made by get_openvpn_source.sh, relative to where you run this "
                         "command, e.g. ../openvpn-2.7.10 from arduino_ide_attempt "
                         "(use forward slashes in Git Bash; backslashes are escape characters there).")
    if DEST.exists():
        shutil.rmtree(DEST)
    for part in PARTS:
        dst = DEST / Path(part).name
        dst.mkdir(parents=True)
        for f in (tree / part).iterdir():
            if f.suffix in (".c", ".h"):
                shutil.copyfile(f, dst / f.name)
    shutil.copyfile(tree / "config_mbedtls.h", DEST / "openvpn" / "config.h")
    print(f"copied {len(list(DEST.rglob('*.c')))} .c files and {len(list(DEST.rglob('*.h')))} headers into {DEST}")


def compile_sketch(cli, tree, workaround, logname):
    cmd = [str(cli), "compile", "--no-color", "--fqbn", "esp32:esp32:esp32", str(SKETCH)]
    if workaround:
        # quoted: paths may contain spaces. Library detection runs g++, so C and C++ flags both.
        extra = "-DHAVE_CONFIG_H " + " ".join(f'"-I{(DEST / Path(p).name).as_posix()}"' for p in PARTS)
        cmd[2:2] = ["--build-property", f"compiler.c.extra_flags={extra}",
                    "--build-property", f"compiler.cpp.extra_flags={extra}"]
    print("running:", " ".join(f'"{c}"' if " " in c else c for c in cmd))
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    log = r.stdout + r.stderr
    for p, tag in ((str(SKETCH), "<sketch>"), (SKETCH.as_posix(), "<sketch>"), (str(HERE), "<here>"),
                   (HERE.as_posix(), "<here>"), (str(Path(tree).resolve()), "<openvpn>"),
                   (Path(tree).resolve().as_posix(), "<openvpn>"),
                   (str(Path.home()), "<home>"), (Path.home().as_posix(), "<home>")):
        log = log.replace(p, tag)
    (HERE / logname).write_text(log, encoding="utf-8")
    errs = re.findall(r"(?:fatal )?error: .*", log)
    print(f"  exit code {r.returncode}: {'build FAILED' if r.returncode else 'build OK'} -> {logname}")
    for e in errs[:5]:
        print("   ", e[:150])
    return r.returncode


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", type=Path)
    ap.add_argument("--compile", action="store_true", help="build it like the IDE's Verify button")
    ap.add_argument("--cli", type=Path, default=IDE_CLI, help="arduino-cli.exe (default: the IDE's own)")
    a = ap.parse_args()
    copy_sources(a.tree)
    if a.compile:
        print("\n1) plain Verify (what the Arduino IDE does):")
        compile_sketch(a.cli, a.tree, False, "arduino_compile_1_verify.log")
        print("\n2) Verify + OpenVPN's -DHAVE_CONFIG_H and include folders (platform.local.txt workaround):")
        compile_sketch(a.cli, a.tree, True, "arduino_compile_2_with_workaround.log")


if __name__ == "__main__":
    main()
