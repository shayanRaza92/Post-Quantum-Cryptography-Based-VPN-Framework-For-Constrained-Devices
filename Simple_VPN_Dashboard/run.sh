#!/usr/bin/env bash
# Starts the simple VPN dashboard (Classical / ML-KEM-512): backend API (which runs the VPN gateway) + frontend.
#
#   ./run.sh                   start everything (Ctrl+C stops everything)
#   ./run.sh --check           verify all dependencies, print a pass/fail list, and exit
#   ./run.sh --reset-password  forget the admin password (the next visit asks for a new one)
#
# Run ./setup.sh once before the first start.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/scripts/env.sh"

API_HOST="127.0.0.1"
API_PORT="${API_PORT:-8000}"
UI_PORT="${UI_PORT:-5173}"

# ============================================================================= --check
check() {
  local fails=0
  ok()   { printf '  \033[32mPASS\033[0m  %s\n' "$*"; }
  bad()  { printf '  \033[31mFAIL\033[0m  %s\n' "$*"; fails=$((fails + 1)); }
  info() { printf '  \033[33mINFO\033[0m  %s\n' "$*"; }

  echo "System tools"
  local py node acli cc
  py="$(find_python)"       && ok "Python 3.11+: $("$py" -V 2>&1)"               || bad "Python 3.11+ missing  ->  $(install_hint python)"
  node="$(find_node)"       && ok "Node.js $("$node" -v)"                        || bad "Node.js ^20.19 / >=22.12 missing  ->  $(install_hint node)"
  acli="$(find_arduino_cli)" && ok "arduino-cli: $("$acli" version 2>/dev/null | awk '{print $3}') ($acli)" || bad "arduino-cli missing  ->  $(install_hint arduino)"
  cc="$(find_cc)"           && ok "C compiler: $cc"                              || bad "C compiler missing  ->  $(install_hint cc)"

  echo "Python backend"
  local vpy; vpy="$(venv_py)"
  if [ -n "$vpy" ]; then
    ok "virtual environment: $("$vpy" -V 2>&1)"
    local missing
    missing="$("$vpy" - "$BACKEND/requirements.txt" <<'PYEOF'
import re, sys
from importlib.metadata import version, PackageNotFoundError
bad = []
for line in open(sys.argv[1]):
    m = re.match(r"\s*([A-Za-z0-9_.-]+)(\[[^\]]*\])?==([^\s#]+)", line)
    if not m:
        continue
    name, want = m.group(1), m.group(3)
    try:
        have = version(name)
        if have != want:
            bad.append(f"{name} {have} (want {want})")
    except PackageNotFoundError:
        bad.append(f"{name} (not installed)")
print("; ".join(bad))
PYEOF
)"
    missing="$(echo "$missing" | tr -d '\r')"
    [ -z "$missing" ] && ok "pinned packages installed (backend/requirements.txt)" || bad "packages: $missing  ->  ./setup.sh"
  else
    bad "backend/.venv missing  ->  ./setup.sh"
  fi

  echo "ML-KEM-512 library"
  if [ -f "$NATIVE_DIR/lib/libmlkem512.$NATIVE_EXT" ]; then
    ok "libmlkem512.$NATIVE_EXT built"
    if [ -n "$vpy" ]; then
      local kat
      if kat="$(cd "$BACKEND" && "$vpy" scripts/check_mlkem.py 2>&1)"; then
        ok "${kat#\[PASS\] }"
      else
        bad "$kat"
      fi
    fi
  else
    bad "libmlkem512.$NATIVE_EXT missing  ->  ./setup.sh"
  fi

  echo "Frontend"
  [ -d "$FRONTEND/node_modules" ] && ok "frontend/node_modules installed" || bad "frontend/node_modules missing  ->  ./setup.sh"
  [ -f "$FRONTEND/package-lock.json" ] && ok "frontend/package-lock.json present" || bad "frontend/package-lock.json missing  ->  ./setup.sh"

  echo "ESP32"
  if [ -n "${acli:-}" ]; then
    esp32_core_installed "$acli" && ok "core $ESP32_CORE $ESP32_CORE_VERSION" || bad "core $ESP32_CORE@$ESP32_CORE_VERSION missing  ->  ./setup.sh"
    [ -f "$PQC_ARDUINO_LIBS/MLKEM512/library.properties" ] \
      && ok "MLKEM512 Arduino library (PQC_VPN/arduino_libraries)" || bad "PQC_VPN/arduino_libraries/MLKEM512 missing"
    for s in classical mlkem512; do
      [ -f "$BUILD_DIR/$s/esp32_client.ino.bin" ] && ok "$s firmware compiled ($BUILD_DIR/$s)" || bad "$s firmware not compiled yet  ->  ./setup.sh"
    done
  fi
  local ports; ports="$(list_board_ports)"
  [ -n "$ports" ] && info "ESP32 boards on USB: $(echo $ports)" || info "no ESP32 board on USB right now (not needed for the check)"

  echo
  if [ "$fails" -eq 0 ]; then printf '\033[32mAll checks passed.\033[0m\n'; return 0; fi
  printf '\033[31m%d check(s) failed.\033[0m Run ./setup.sh (and install the missing tools listed above).\n' "$fails"
  return 1
}

# ============================================================================= start
start() {
  local node vpy; node="$(find_node)"; vpy="$(venv_py)"
  [ -n "$vpy" ] && [ -n "$node" ] && [ -d "$FRONTEND/node_modules" ] || {
    echo "Dependencies missing. Run ./run.sh --check for details, then ./setup.sh."; exit 1; }

  local pids=()
  cleanup() { trap - INT TERM EXIT; kill "${pids[@]}" 2>/dev/null; wait 2>/dev/null; }
  trap cleanup INT TERM EXIT

  (cd "$BACKEND" && exec "$vpy" -m uvicorn --factory vpn.api.app:create_app --host "$API_HOST" --port "$API_PORT" --log-level warning) &
  pids+=($!)
  (cd "$FRONTEND" && PATH="$(dirname "$node"):$PATH" exec npm run dev -- --host 127.0.0.1 --port "$UI_PORT" --strictPort) &
  pids+=($!)
  echo "Dashboard: http://127.0.0.1:$UI_PORT   (API on $API_HOST:$API_PORT)   Ctrl+C to stop."
  # Stop everything as soon as either process exits (portable: macOS ships bash 3.2, no `wait -n`)
  while kill -0 "${pids[0]}" 2>/dev/null && kill -0 "${pids[1]}" 2>/dev/null; do sleep 1; done
}

case "${1:-}" in
  --check)          check; exit $? ;;
  --reset-password) "$(venv_py)" "$BACKEND/scripts/reset_password.py"; exit $? ;;
  "")               start ;;
  *)                echo "usage: ./run.sh [--check | --reset-password]"; exit 2 ;;
esac
