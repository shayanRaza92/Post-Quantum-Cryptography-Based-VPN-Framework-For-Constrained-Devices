# ML-KEM-512 VPN (ESP32 to Laptop)

This is the classical VPN in [`../Non_PQC_VPN/`](../Non_PQC_VPN/README.md) with one change: the
key agreement is **ML-KEM-512** (NIST FIPS 203) instead of X25519. The signatures stay **Ed25519**.

Why this matters: an attacker could record the encrypted traffic today and, with a future quantum
computer, break X25519 and read it later (*"harvest now, decrypt later"*). With ML-KEM-512 the secret
key is agreed in a way that is designed to resist quantum computers, so recorded traffic stays
private. The signatures only prove who is talking *at the moment of the handshake*, so they are the
smaller risk; a post-quantum signature is the next step (see [`../PQC_VPN/`](../PQC_VPN/README.md)).

| | Classical (`Non_PQC_VPN`) | This folder |
|---|---|---|
| Proving who you are (signatures) | Ed25519 | Ed25519 (the same) |
| Agreeing on a secret key | X25519 | **ML-KEM-512** |
| Encrypting messages | AES-256-GCM | AES-256-GCM (the same) |
| Changing keys while connected | fresh X25519 every 1,000 messages / 5 min | fresh **ML-KEM-512** every 1,000 messages / 5 min |
| Algorithm ID in message 1 | `0x01` | `0x02` |
| Size of messages 1 / 2 / 3 / 4 | 82 / 128 / 96 / 40 bytes | 850 / 864 / 96 / 40 bytes |
| Whole handshake | 346 bytes | 1,850 bytes |
| Gateway port | 9000 | **9200** (both gateways can run at the same time) |

ML-KEM adds 768 bytes to message 1 (the ESP32's 800-byte one-time key instead of 32 bytes) and 736
bytes to message 2 (the 768-byte ciphertext instead of 32 bytes).

## What is in this folder

* `esp32_client/`: the ESP32 code. It is `PQC_VPN/esp32_client` with ML-DSA-44 replaced by Ed25519
  (`DeviceIdentity` is the classical one, and the signature steps in `AuthManager` use libsodium).
* `laptop_server/`: the gateway. It is `PQC_VPN/laptop_server` with the gateway's ML-DSA-44 key
  replaced by its classical Ed25519 key.

The ML-KEM-512 library is not copied here: the ESP32 uses `PQC_VPN/arduino_libraries/MLKEM512`
(already installed in `~/Arduino/libraries`), and `build_native_libs.sh` builds the laptop copy from
the same source.

The ESP32 keeps its Ed25519 key in the same flash slot as the classical VPN, and the gateway uses the
same key as the classical gateway. So a board registered for the classical VPN is already registered
here, with the same public key.

## How to run it

**1. Gateway (laptop)**
```bash
cd ~/Downloads/VPN1/FYP/MLKEM512_VPN/laptop_server
./build_native_libs.sh          # only once: builds libmlkem512.so
../../.venv/bin/python server.py
```
It prints its IP and waits on port **9200**.

**2. ESP32**
In `esp32_client/config.h` check `WIFI_SSID`, `WIFI_PASSWORD`, `GATEWAY_IP` (printed by `server.py`)
and `DEVICE_ID`. Then upload:
```bash
cd ~/Downloads/VPN1/FYP/MLKEM512_VPN
ARD=/opt/arduino-ide/resources/app/lib/backend/resources/arduino-cli
$ARD compile --fqbn esp32:esp32:esp32 esp32_client && $ARD upload --fqbn esp32:esp32:esp32:UploadSpeed=115200 -p /dev/ttyUSB0 esp32_client
```
Open the Serial Monitor at **115200 baud**. The board prints the whole handshake step by step.
(The self-tests for SHA-256, HMAC, AES-GCM, ML-KEM-512 and Ed25519 run when `BENCHMARK_MODE` is 1.)

**3. Register the board (only if it is new)**
The board prints `Public Key : ...` (64 hex characters) at start-up. Put it in
`laptop_server/authorized_devices.json` under the board's `DEVICE_ID`. The gateway picks up the change
without a restart.

## How it was tested
* The firmware compiles for the ESP32 (79% of flash, 18% of RAM).
* A laptop test client playing the ESP32 ran the full handshake against this gateway: 850 + 864 + 96 +
  40 = 1,850 bytes, both Ed25519 signatures checked, both HMAC tags matched. It then sent data through
  the tunnel, replaced the keys with a fresh ML-KEM-512 exchange (epoch 1) and sent data again.
* A client with an unregistered key was refused with `AUTH_NO` after message 3.
