#!/usr/bin/env python3
"""Copies strongSwan's core library into the Arduino sketch, and optionally builds it.

  python prepare_sketch.py <strongswan-6.1.0 tree>            # then press Verify in the Arduino IDE
  python prepare_sketch.py <tree> --compile [--cli <arduino-cli.exe>]

The copy (strongswan_on_arduino/src/libstrongswan, ~3 MB, GPL-2.0) is gitignored:
it can always be regenerated from the checksum-verified tree that
../get_strongswan_source.sh downloads.

--compile runs the same build the IDE's Verify button runs (the arduino-cli bundled
with the IDE, board esp32:esp32:esp32, the IDE's default arduino-esp32 core) and
saves the full output to arduino_compile.log plus a short summary.
"""
import argparse
import os
import re
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKETCH = HERE / "strongswan_on_arduino"
DEST = SKETCH / "src" / "libstrongswan"
SKIP_DIRS = {"plugins", "tests"}           # optional plugins and unit tests are not part of the core
IDE_CLI = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Arduino IDE" / "resources" / "app" / \
    "lib" / "backend" / "resources" / "arduino-cli.exe"


def copy_core(tree):
    src = Path(tree) / "src" / "libstrongswan"
    if not src.exists():
        raise SystemExit(f"{src.resolve()} not found.\n"
                         "Pass the strongswan-6.1.0 folder made by get_strongswan_source.sh, "
                         "relative to where you run this command, e.g. ../strongswan-6.1.0 from arduino_ide_attempt "
                         "(use forward slashes in Git Bash; backslashes are escape characters there).")
    if DEST.exists():
        shutil.rmtree(DEST)
    shutil.copytree(src, DEST, ignore=lambda d, names: [n for n in names
                    if (Path(d) == src and n in SKIP_DIRS) or n.endswith((".o", ".lo", ".la", ".in", ".am"))
                    or n in ("Makefile", ".deps", ".libs")])
    c_files = list(DEST.rglob("*.c"))
    print(f"copied {len(c_files)} .c files and {len(list(DEST.rglob('*.h')))} headers into {DEST}")


def compile_sketch(cli, tree, workaround, logname):
    """workaround=False: exactly the IDE's Verify button.
    workaround=True: also give gcc the two options strongSwan's own build uses
    (-I src/libstrongswan and -include config.h). The IDE has no setting for this;
    it is what a platform.local.txt edit would do. The library-detection step runs
    g++, so the options go to both the C and the C++ flags."""
    cmd = [str(cli), "compile", "--no-color", "--fqbn", "esp32:esp32:esp32", str(SKETCH)]
    if workaround:
        cfg = HERE / "_config_esp32.h"          # gitignored helper, absolute path inside
        cfg.write_text(f'#include "{(Path(tree).resolve() / "config.h").as_posix()}"\n#undef HAVE_INT128\n',
                       encoding="utf-8")
        extra = f'"-I{DEST.as_posix()}" -include "{cfg.as_posix()}"'   # quoted: paths may contain spaces
        cmd[2:2] = ["--build-property", f"compiler.c.extra_flags={extra}",
                    "--build-property", f"compiler.cpp.extra_flags={extra}"]
    print("running:", " ".join(f'"{c}"' if " " in c else c for c in cmd))
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    log = r.stdout + r.stderr
    for p, tag in ((str(SKETCH), "<sketch>"), (SKETCH.as_posix(), "<sketch>"), (str(HERE), "<here>"),
                   (HERE.as_posix(), "<here>"), (str(Path(tree).resolve()), "<strongswan>"),
                   (Path(tree).resolve().as_posix(), "<strongswan>"),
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
    copy_core(a.tree)
    if a.compile:
        print("\n1) plain Verify (what the Arduino IDE does):")
        compile_sketch(a.cli, a.tree, False, "arduino_compile_1_verify.log")
        print("\n2) Verify + strongSwan's include path and config.h (platform.local.txt workaround):")
        compile_sketch(a.cli, a.tree, True, "arduino_compile_2_with_workaround.log")


if __name__ == "__main__":
    main()
