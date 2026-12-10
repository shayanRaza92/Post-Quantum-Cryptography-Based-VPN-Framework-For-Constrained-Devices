#!/usr/bin/env bash
# Builds the ML-KEM-512 library that the dashboard gateway loads through ctypes:
#   libmlkem512.<ext> : ML-KEM-512 (FIPS 203), mlkem-native
# <ext> is "dylib" on macOS, "dll" on Windows (MSYS2 / Git Bash with gcc) and "so" on Linux.
#
# Works like MLKEM512_VPN/laptop_server/build_native_libs.sh, which is left unchanged: it compiles
# the SAME C sources and mlkem_native_config.h as the ESP32 firmware (PQC_VPN/arduino_libraries/)
# with MLKEM512_VPN's host_shim/, which takes esp_fill_random() from the OS CSPRNG.
#
# Usage:  ./build_native_libs.sh            (needs a C compiler: cc / clang / gcc)
#         OUT_DIR=/some/dir ./build_native_libs.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../../../.." && pwd)"
SRC="$REPO/PQC_VPN/arduino_libraries/MLKEM512/src"
SHIM="$REPO/MLKEM512_VPN/laptop_server/host_shim"
OUT_DIR="${OUT_DIR:-$HERE/lib}"
CC="${CC:-cc}"
LDLIBS=()

case "$(uname -s)" in
  Darwin)               EXT="dylib"; CFLAGS=(-O2 -fPIC -std=c99 -dynamiclib) ;;
  MINGW*|MSYS*|CYGWIN*) EXT="dll";   CFLAGS=(-O2 -std=c99 -shared -static-libgcc); LDLIBS=(-lbcrypt) ;;
  *)                    EXT="so";    CFLAGS=(-O2 -fPIC -std=c99 -shared) ;;
esac

if [[ ! -d "$SRC/mlkem_native" ]]; then
  echo "ERROR: bundled sources not found at $SRC/mlkem_native" >&2
  exit 1
fi
mkdir -p "$OUT_DIR"
echo "Building libmlkem512.$EXT (mlkem-native, ML-KEM-512) ..."
"$CC" "${CFLAGS[@]}" -I"$SHIM" -I"$SRC" -I"$SRC/mlkem_native" \
    "$SRC/mlkem_native"/*.c "$SRC/mlkem_native"/fips202/*.c "$SHIM/host_random.c" \
    -o "$OUT_DIR/libmlkem512.$EXT" "${LDLIBS[@]}"
echo "      -> $OUT_DIR/libmlkem512.$EXT"
