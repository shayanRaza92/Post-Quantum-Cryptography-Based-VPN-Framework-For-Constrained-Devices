# Shared tool detection for setup.sh and run.sh (source this file; do not run it).
# Works on macOS, Linux and Windows (Git Bash / MSYS2). Every finder prints the path it found, or nothing.

DASH_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$DASH_ROOT/.." && pwd)"
BACKEND="$DASH_ROOT/backend"
FRONTEND="$DASH_ROOT/frontend"
VENV="$BACKEND/.venv"
BUILD_DIR="$DASH_ROOT/.build"

ESP32_CORE="esp32:esp32"
ESP32_CORE_VERSION="3.3.12"          # The core version the firmware in this repo is built with
ESP32_FQBN="esp32:esp32:esp32"       # "ESP32 Dev Module"
ESP32_INDEX_URL="https://espressif.github.io/arduino-esp32/package_esp32_index.json"
IDE_ARDUINO_CLI="/Applications/Arduino IDE.app/Contents/Resources/app/lib/backend/resources/arduino-cli"

# The two VPN modes the dashboard runs
SKETCH_CLASSICAL="$REPO_ROOT/Non_PQC_VPN/esp32_client"       # Classical:  Ed25519 + X25519
SKETCH_MLKEM512="$REPO_ROOT/MLKEM512_VPN/esp32_client"       # ML-KEM-512: Ed25519 + ML-KEM-512
PQC_ARDUINO_LIBS="$REPO_ROOT/PQC_VPN/arduino_libraries"      # MLKEM512 Arduino library, used in place

NATIVE_DIR="$BACKEND/vpn/algorithms/native"
case "$(uname -s)" in
  Darwin)               OS_KIND="mac";     NATIVE_EXT="dylib" ;;
  MINGW*|MSYS*|CYGWIN*) OS_KIND="windows"; NATIVE_EXT="dll" ;;
  *)                    OS_KIND="linux";   NATIVE_EXT="so" ;;
esac

# --- Python inside backend/.venv (bin/ on macOS/Linux, Scripts/ on Windows) ---
venv_py() {
  if [ -x "$VENV/bin/python" ]; then echo "$VENV/bin/python"
  elif [ -x "$VENV/Scripts/python.exe" ]; then echo "$VENV/Scripts/python.exe"
  else return 1; fi
}

# --- Python 3.11 or newer ---
find_python() {
  local c v
  for c in python3.13 python3.12 python3.11 \
           /opt/homebrew/bin/python3.13 /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 \
           /usr/local/bin/python3.13 /usr/local/bin/python3.12 /usr/local/bin/python3.11 python3 python; do
    command -v "$c" >/dev/null 2>&1 || continue
    v="$("$c" -c 'import sys; print(sys.version_info >= (3, 11))' 2>/dev/null | tr -d '\r')"
    if [ "$v" = "True" ]; then command -v "$c"; return 0; fi
  done
  return 1
}

# --- Node.js ^20.19 or >=22.12 (required by Vite 8) ---
find_node() {
  local n v major minor
  for n in node /opt/homebrew/bin/node /usr/local/bin/node; do
    command -v "$n" >/dev/null 2>&1 || continue
    v="$("$n" -v 2>/dev/null | tr -d 'v\r')"
    major="${v%%.*}"; minor="$(echo "$v" | cut -d. -f2)"
    if { [ "$major" -eq 20 ] && [ "$minor" -ge 19 ]; } || { [ "$major" -eq 22 ] && [ "$minor" -ge 12 ]; } || [ "$major" -ge 23 ]; then
      command -v "$n"; return 0
    fi
  done
  return 1
}

# --- arduino-cli: on PATH, else the copy bundled with Arduino IDE 2.x ---
find_arduino_cli() {
  if command -v arduino-cli >/dev/null 2>&1; then command -v arduino-cli; return 0; fi
  local c
  for c in "$IDE_ARDUINO_CLI" \
           "/opt/arduino-ide/resources/app/lib/backend/resources/arduino-cli" \
           "${LOCALAPPDATA:-}/Programs/Arduino IDE/resources/app/lib/backend/resources/arduino-cli.exe" \
           "/c/Program Files/Arduino IDE/resources/app/lib/backend/resources/arduino-cli.exe"; do
    [ -x "$c" ] && { echo "$c"; return 0; }
  done
  return 1
}

# --- C compiler (only needed to build libmlkem512) ---
find_cc() {
  if [ "$OS_KIND" = "mac" ] && ! xcode-select -p >/dev/null 2>&1; then return 1; fi
  local c
  for c in "${CC:-cc}" gcc clang; do
    command -v "$c" >/dev/null 2>&1 && { command -v "$c"; return 0; }
  done
  return 1
}

esp32_core_installed() {  # true if esp32:esp32 is installed at exactly the pinned version
  "$1" core list 2>/dev/null | tr -d '\r' | awk -v c="$ESP32_CORE" -v v="$ESP32_CORE_VERSION" '$1 == c && $2 == v {f=1} END {exit !f}'
}

# --- USB serial ports that look like ESP32 boards ---
list_board_ports() {
  if [ "$OS_KIND" = "windows" ]; then
    powershell.exe -NoProfile -Command "[System.IO.Ports.SerialPort]::GetPortNames() -join ' '" 2>/dev/null | tr -d '\r' || true
  else
    ls /dev/cu.usbserial* /dev/cu.SLAB_USBtoUART* /dev/cu.wchusbserial* /dev/cu.usbmodem* /dev/ttyUSB* /dev/ttyACM* 2>/dev/null || true
  fi
}

install_hint() {  # install_hint <tool>
  case "$OS_KIND:$1" in
    mac:homebrew)  echo '/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"' ;;
    mac:python)    echo "brew install python@3.12      (any 3.11+)" ;;
    mac:node)      echo "brew install node" ;;
    mac:arduino)   echo "brew install arduino-cli      (or install Arduino IDE 2.x, which includes it)" ;;
    mac:cc)        echo "xcode-select --install" ;;
    windows:python)  echo "winget install Python.Python.3.12" ;;
    windows:node)    echo "winget install OpenJS.NodeJS.LTS" ;;
    windows:arduino) echo "winget install ArduinoSA.CLI   (or install Arduino IDE 2.x, which includes it)" ;;
    windows:cc)      echo "install MSYS2 (https://www.msys2.org) and run: pacman -S mingw-w64-ucrt-x86_64-gcc" ;;
    *:python)  echo "install Python 3.11+ with your package manager" ;;
    *:node)    echo "install Node.js 22 LTS (https://nodejs.org)" ;;
    *:arduino) echo "install arduino-cli (https://arduino.github.io/arduino-cli)" ;;
    *:cc)      echo "install gcc (e.g. sudo apt install build-essential)" ;;
  esac
}
