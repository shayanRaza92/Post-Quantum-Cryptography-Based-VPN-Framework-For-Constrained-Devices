# Simple VPN Dashboard

A small web dashboard that runs the project's VPN gateway for ESP32 boards and shows what it is doing.
It has three pages (**Overview**, **Logs**, **Settings**) and runs one of two VPN modes:

| Mode | Device authentication | Key exchange | Gateway port | Firmware | Handshake on the wire |
|---|---|---|---|---|---|
| **Classical** | Ed25519 | X25519 | 9000 | `Non_PQC_VPN/esp32_client` | 346 B |
| **ML-KEM-512** | Ed25519 | ML-KEM-512 (FIPS 203) | 9200 | `MLKEM512_VPN/esp32_client` | 1850 B |

Both modes encrypt data with AES-256-GCM (27 bytes of overhead per message) and rekey the same way.
ML-DSA, the full `PQC_VPN` mode and the benchmarks are **not** part of this dashboard. The full
dashboard is in `vpn_dashboard/`, which is left unchanged.

The main thing the dashboard shows is **the same message with and without the VPN**: what the board
sent, readable by anyone on the network if there were no VPN, next to the encrypted frame that
actually went over Wi-Fi.

---

## Quick start

```bash
cd Simple_VPN_Dashboard
./setup.sh          # once: Python venv, ML-KEM-512 library, frontend, ESP32 core + test compile
./run.sh --check    # optional: lists what is installed and what is missing
./run.sh            # starts everything; open http://127.0.0.1:5173
```

On Windows run these in **Git Bash** (comes with Git for Windows).

### What you need installed

| Tool | macOS | Windows | Linux |
|---|---|---|---|
| Python 3.11+ | `brew install python@3.12` | `winget install Python.Python.3.12` | package manager |
| Node.js ^20.19 or 22.12+ | `brew install node` | `winget install OpenJS.NodeJS.LTS` | nodejs.org |
| arduino-cli | `brew install arduino-cli` or Arduino IDE 2.x | Arduino IDE 2.x (includes it) | arduino-cli |
| C compiler (for ML-KEM-512) | `xcode-select --install` | MSYS2 + `pacman -S mingw-w64-ucrt-x86_64-gcc` | gcc |

`setup.sh` never installs these tools: it prints the command for each missing tool and skips the
steps that need it. It is safe to run again. It does:

1. `backend/.venv` with `backend/requirements.txt`.
2. `libmlkem512.dylib / .so / .dll` (built from the same C code as the ESP32 firmware) plus a quick
   encapsulate / decapsulate self-check (`backend/scripts/check_mlkem.py`).
3. `npm ci` in `frontend/`.
4. The `esp32:esp32` 3.3.12 core and a test compile of both firmwares. Nothing is uploaded.

---

## Running

1. **Stop any original gateway** (`Non_PQC_VPN/laptop_server` or `MLKEM512_VPN/laptop_server`).
   The dashboard runs its own gateway on the same port.
2. `./run.sh` starts the backend (FastAPI on 127.0.0.1:8000, with the VPN gateway inside it) and the
   website (127.0.0.1:5173). Ctrl+C stops all of it.
3. Open <http://127.0.0.1:5173>. The first visit asks you to create an admin password (12+
   characters). Forgotten it? Stop the dashboard and run `./run.sh --reset-password`.

`VPN_GATEWAY_AUTOSTART=0 ./run.sh` starts without the gateway (start it from the Overview page).

---

## The three pages

### Overview
- **VPN gateway**: running or stopped, Start / Stop, the active mode, and the address the boards
  connect to (laptop IP and port).
- **Numbers**: devices online, messages through the VPN, data protected, key changes (rekeys).
- **Send a message through the VPN**: pick a connected board, type a line (up to 200 characters)
  and send it:
  - *this laptop → ESP32*: the gateway encrypts it into that board's tunnel straight away (within
    about a second). The board prints it as `<- RECEIVED … decrypted : "…"`.
  - *ESP32 → this laptop*: the line is typed into the board over USB; the board sends it through
    the tunnel and the gateway replies `SERVER_ACK_FOR_<device>: <your text>`.
- **Data: without VPN vs with VPN**: the newest message in two panels:
  - *Without VPN, anyone can read it*: the message as text, and its size.
  - *With VPN, what is actually sent*: the encrypted frame as hex (first 64 bytes), and its size.
  
  Below it is a table of recent messages in both directions, each labelled: *typed on this
  dashboard*, *typed on the ESP32*, *gateway's reply*, or *automatic ping*.

  **No automatic pings.** Boards flashed by the dashboard send nothing on their own: only the lines
  you type (plus a key change every 5 minutes). The firmware used to send `STATUS_PING #n` every
  1.5 s; to get that back, set *Settings → Advanced → Automatic ping from the boards* (e.g. 1.5) and
  flash the boards again. Pings from such boards are hidden unless you tick *Show automatic pings*.
- **Terminals**, side by side:
  - *VPN gateway*: what the gateway on this laptop is doing (connections, handshakes, rekeys,
    messages), live. Tick *every message* to see each frame.
  - *ESP32 (USB)*: the serial output of a board plugged into this laptop (*Open terminal*), with a
    line at the bottom to type to it. Key material in the output is hidden.
- **Devices**: who is connected, since when, data in and out. Disconnect, block or unblock a device.
- **Needs attention**: for example, Wi-Fi is not set yet, or recent warnings.

### Logs
Everything the gateway did, in plain language, with live updates:
- Filter by kind: connections & handshakes, data & key changes, disconnections, VPN / boards / settings.
- Detail level: *Normal*, *Every message*, or *Problems only*.
- A second tab lists the **admin actions** (mode switches, flashing, registering keys, blocking, and
  settings changes).

### Settings
- **VPN mode**: pick Classical or ML-KEM-512, then *Switch*. The dashboard shows the plan,
  flashes every known board with the new firmware one at a time, and then restarts the gateway in
  the new mode. If a step fails, it stops there.
- **Wi-Fi for the boards**: the network name and password built into the firmware.
- **Devices**: every device the VPN knows, with its status (online / offline / blocked), the modes it
  is registered for and its key fingerprint. From here you can:
  - **Register a device** by typing its device ID (as in its `config.h`, e.g. `esp32-05`) and pasting
    its public key (the 64 hex characters the board prints after `Device Public Key :`; the whole
    line can be pasted). The dashboard shows the fingerprint and what will change before anything is
    written. The key goes into both modes' allowlists.
  - **Change key**: replace a device's key (its old key stops working and a live tunnel is closed).
  - **Block / Unblock**, **Disconnect**, and **Remove** (takes the key out of both allowlists and
    closes a live tunnel).
  
  A key that another device already has is refused. Allowlist files are backed up before each change,
  and every change is recorded under *Logs → Admin actions*.
- **ESP32 boards on USB**: *1. Identify* → *2. Flash* (current mode) → *3. Register key*.
- **Advanced** (collapsed): VPN gateway ports and handshake timeouts per mode, admin password, storage paths.

---

## Adding an ESP32 board

If you already flashed a board yourself (e.g. from the Arduino IDE), just use **Settings → Devices →
Register a device** with its ID and public key. Otherwise, the dashboard can flash it for you.
All boards are powered over USB from the gateway laptop. On **Settings → ESP32 boards on USB**:

1. **Identify** reads the board's MAC (the board restarts; nothing is written) and gives it a fixed
   ID (`esp32-01`, `esp32-02`, …).
2. **Flash** builds the current mode's firmware from a temporary copy of the sketch, with a generated
   `config.h` (Wi-Fi from Settings, this laptop's IP, the mode's port, the device ID), and uploads it.
   Before the upload, the flash regions it overwrites are backed up. The board's identity key (in NVS)
   is never touched.
3. **Register key**: after booting, the board prints its public key. The dashboard shows its
   fingerprint for you to confirm, then adds it to **both** allowlists
   (`Non_PQC_VPN/laptop_server/authorized_devices.json` and the one in `MLKEM512_VPN/laptop_server/`).
   Both firmwares use the same Ed25519 identity key, so one registration covers both modes.

**Typing on the board** (*ESP32 → this laptop*) uses a small addition to both firmwares
(`sendTypedLine()` in `Non_PQC_VPN/esp32_client/esp32_client.ino` and
`MLKEM512_VPN/esp32_client/esp32_client.ino`): a line typed on the serial input is sent through the
tunnel as the board's next message. The automatic ping interval is `AUTO_PING_INTERVAL_MS`: 0 (off)
by default, also when you flash from the Arduino IDE. Note: the original `laptop_server` gateways close
a tunnel after 30 s without data (`TUNNEL_IDLE_TIMEOUT` in their `config.py`), so with them either
raise that above 300 s or add `#define AUTO_PING_INTERVAL_MS 1500` to the board's `config.h`. With pings off, the gateway waits
for the board's 5-minute key change instead of closing a quiet tunnel after 30 s. Boards flashed
before this change still work, but keep pinging and ignore typed lines; flash them again. The Arduino IDE serial monitor works too (set it to "Newline").

The laptop and the boards must be on the same 2.4 GHz WPA2 network that lets devices reach each other
(a phone hotspot works). The gateway IP is built into the firmware, so if the laptop's IP changes, flash
the boards again.

---

## Security and stored data

- **No key material leaves the gateway modules.** Events, logs and API responses contain SHA-256
  fingerprints only. Events cannot contain long hex strings.
- **The with/without VPN view** is kept in memory only (the last 200 messages); it is never written to
  the database. Readable text is masked the same way as in the logs.
- **Login**: one admin password (scrypt hash), HttpOnly SameSite=Strict cookie and a CSRF header for
  every change, failed logins rate-limited. The API listens on 127.0.0.1 only.
- **Stored in `backend/data/`** (git-ignored): `dashboard.db` (events, admin actions, password hash),
  `config.json` (settings, active mode), `secrets.json` (Wi-Fi), `boards.json` (MAC → device ID),
  `backups/` (allowlists and firmware).

---

## Folder layout

```
Simple_VPN_Dashboard/
  setup.sh, run.sh, scripts/env.sh     setup, start, --check
  backend/
    vpn/core/            settings, events, registry, login, audit log
    vpn/algorithms/      Ed25519, X25519, ML-KEM-512 (+ native/ build script)
    vpn/phases/          handshake, authentication, key derivation, data tunnel, rekey
    vpn/gateway/         the TCP gateway (one mode at a time)
    vpn/devices/         USB boards: identify, flash, serial output, key registration
    vpn/api/             FastAPI routes + WebSocket
    scripts/             check_mlkem.py, reset_password.py, board_test.py
    tests/
  frontend/src/pages/    Overview.tsx, Logs.tsx, Settings.tsx
```

---

## Tests

```bash
cd backend && .venv/bin/python -m pytest          # Windows: .venv/Scripts/python -m pytest
cd frontend && npm run build
```

The backend tests cover settings, events (no key material), every algorithm (test vectors and
kyber-py interoperability), each phase, the gateway with test devices in both modes (handshake sizes,
data, rekeys, blocking, tampering), the with/without VPN traffic view, USB board handling, the API
(login, CSRF, every route, no secrets in responses), and an end-to-end run of both modes. A few tests
that need Unix file permissions or shell scripts are skipped on Windows.

Real-board checks: `backend/scripts/board_test.py` (asks before flashing).

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "The gateway did not start … address in use" | Another program uses port 9000 / 9200, usually an original `laptop_server` gateway. Stop it, then *Start*. |
| Board prints `[TCP] Connection failed.` | Different networks, client isolation, or the laptop's IP changed since flashing (flash again). |
| Board prints `[AUTH] Handshake failed.` | The key is not registered or is blocked, or the board runs the other mode's firmware. |
| ML-KEM-512 mode will not start | `libmlkem512` is missing: run `./setup.sh` (needs a C compiler). |
| Flash fails | Check the cable and close any serial monitor (Arduino IDE) using the port. |
| Locked out | `./run.sh --reset-password`, then set a new password. |
