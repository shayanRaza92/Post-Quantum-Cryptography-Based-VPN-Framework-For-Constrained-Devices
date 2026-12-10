#!/usr/bin/env bash
# One-time (and repeatable) setup of the simple VPN dashboard (macOS, Linux, or Windows Git Bash).
#
#   ./setup.sh
#
# 1. Checks the system tools (Python 3.11+, Node.js, arduino-cli, C compiler). It never installs
#    them: for each missing tool it prints the command to run, and skips the steps that need it.
# 2. Python backend: backend/.venv + backend/requirements.txt.
# 3. Native ML-KEM-512 library for the gateway (libmlkem512.dylib / .so / .dll), with a quick
#    encapsulate/decapsulate self-check.
# 4. Frontend: npm ci (or npm install if package-lock.json does not exist yet).
# 5. ESP32: esp32:esp32 core 3.3.12, then a test compile of both firmwares (Classical and
#    ML-KEM-512). Nothing is uploaded to a board: flashing is done from the dashboard's Settings page.
#
# Safe to run again: finished steps are quick no-ops.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/scripts/env.sh"

FAILED=()
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fail() { FAILED+=("$1"); printf '\033[31m   FAILED: %s\033[0m\n' "$1"; }

# ----------------------------------------------------------------------------- 1. system tools
step "1/5 System tools"
PY="$(find_python)";        [ -n "$PY" ]    && echo "   Python 3.11+  : $PY ($("$PY" -V 2>&1))" || echo "   Python 3.11+  : MISSING  ->  $(install_hint python)"
NODE="$(find_node)";        [ -n "$NODE" ]  && echo "   Node.js       : $NODE ($("$NODE" -v))"  || echo "   Node.js       : MISSING or too old (need ^20.19 or >=22.12)  ->  $(install_hint node)"
ACLI="$(find_arduino_cli)"; [ -n "$ACLI" ]  && echo "   arduino-cli   : $ACLI"                   || echo "   arduino-cli   : MISSING  ->  $(install_hint arduino)"
CCBIN="$(find_cc)";         [ -n "$CCBIN" ] && echo "   C compiler    : $CCBIN"                  || echo "   C compiler    : MISSING  ->  $(install_hint cc)"
if [ "$OS_KIND" = "mac" ] && ! command -v brew >/dev/null 2>&1 && { [ -z "$PY" ] || [ -z "$NODE" ]; }; then
  echo "   Homebrew      : MISSING  ->  $(install_hint homebrew)"
fi

# ----------------------------------------------------------------------------- 2. python backend
step "2/5 Python backend (backend/.venv)"
if [ -z "$PY" ]; then
  fail "Python backend skipped: install Python 3.11+ first"
else
  VPY="$(venv_py)"
  if [ -z "$VPY" ] || ! "$VPY" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
    rm -rf "$VENV"
    "$PY" -m venv "$VENV" || fail "could not create the virtual environment"
    VPY="$(venv_py)"
  fi
  if [ -n "$VPY" ]; then
    "$VPY" -m pip install --quiet --upgrade pip &&
    "$VPY" -m pip install --quiet -r "$BACKEND/requirements.txt" &&
    echo "   installed backend/requirements.txt" ||
    fail "pip install -r backend/requirements.txt"
  fi
fi

# ----------------------------------------------------------------------------- 3. native library
step "3/5 Native ML-KEM-512 library (libmlkem512.$NATIVE_EXT)"
if [ -z "$CCBIN" ]; then
  fail "native library skipped: install a C compiler first"
else
  if out="$(CC="$CCBIN" "$NATIVE_DIR/build_native_libs.sh" 2>&1)"; then
    echo "$out" | grep -E '^\[|->' | sed 's/^ */   /'
  else
    echo "$out" | tail -10
    # On Windows the .dll cannot be replaced while a running dashboard or test has it loaded
    fail "build of libmlkem512.$NATIVE_EXT (if the dashboard is running, stop it and run ./setup.sh again)"
  fi
fi
VPY="$(venv_py)"
if [ -n "$VPY" ] && [ -f "$NATIVE_DIR/lib/libmlkem512.$NATIVE_EXT" ]; then
  (cd "$BACKEND" && "$VPY" scripts/check_mlkem.py | sed 's/^/   /') || fail "ML-KEM-512 self-check"
fi

# ----------------------------------------------------------------------------- 4. frontend
step "4/5 Frontend (frontend/node_modules)"
if [ -z "$NODE" ]; then
  fail "frontend skipped: install Node.js first"
else
  export PATH="$(dirname "$NODE"):$PATH"   # npm needs node on PATH
  if [ -f "$FRONTEND/package-lock.json" ]; then
    (cd "$FRONTEND" && npm ci --no-audit --no-fund) || fail "npm ci"
  else
    (cd "$FRONTEND" && npm install --no-audit --no-fund) || fail "npm install"
  fi
fi

# ----------------------------------------------------------------------------- 5. arduino / esp32
step "5/5 ESP32 toolchain (core $ESP32_CORE@$ESP32_CORE_VERSION) and test compile"
if [ -z "$ACLI" ]; then
  fail "ESP32 toolchain skipped: install arduino-cli first"
else
  if esp32_core_installed "$ACLI"; then
    echo "   $ESP32_CORE $ESP32_CORE_VERSION already installed"
  else
    # --additional-urls is passed per command, so no arduino-cli or Arduino IDE settings are changed
    "$ACLI" core update-index --additional-urls "$ESP32_INDEX_URL" &&
    "$ACLI" core install "$ESP32_CORE@$ESP32_CORE_VERSION" --additional-urls "$ESP32_INDEX_URL" ||
    fail "arduino-cli core install $ESP32_CORE@$ESP32_CORE_VERSION"
  fi
  # WiFi, Preferences, mbedTLS and libsodium come with the core; MLKEM512 is used in place
  # from PQC_VPN/arduino_libraries (--libraries).
  for mode in classical mlkem512; do
    if [ "$mode" = mlkem512 ]; then dir="$SKETCH_MLKEM512"; extra=(--libraries "$PQC_ARDUINO_LIBS"); else dir="$SKETCH_CLASSICAL"; extra=(); fi
    out="$("$ACLI" compile --fqbn "$ESP32_FQBN" ${extra[@]+"${extra[@]}"} --build-path "$BUILD_DIR/$mode" "$dir" 2>&1)"
    if [ $? -eq 0 ]; then
      echo "   $mode firmware: $(echo "$out" | grep -m1 'Sketch uses')"
    else
      echo "$out" | tail -15; fail "test compile of the $mode firmware"
    fi
  done
fi

# ----------------------------------------------------------------------------- summary
echo
if [ ${#FAILED[@]} -eq 0 ]; then
  printf '\033[32mSetup complete.\033[0m  Check:  ./run.sh --check     Start:  ./run.sh\n'
else
  printf '\033[31mSetup incomplete (%d):\033[0m\n' "${#FAILED[@]}"; printf '  - %s\n' "${FAILED[@]}"
  echo "Install what is listed under step 1, then run ./setup.sh again."
  exit 1
fi
