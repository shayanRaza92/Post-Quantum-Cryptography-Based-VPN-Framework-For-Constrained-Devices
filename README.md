# Post-Quantum VPN for Small IoT Devices (ESP32)

This is our final year project. We built a small VPN for ESP32 boards in two versions:

* a **classical** version, with the algorithms most VPNs use today (Ed25519 and X25519), and
* a **post-quantum** version, with the new NIST algorithms that are designed to resist quantum computers (ML-DSA-44 and ML-KEM-512).

Both versions work the same way. In a four-message **handshake**, the ESP32 and the gateway prove who they are and agree on a secret key. After that, every message is encrypted with AES-256-GCM, and the keys are replaced regularly. We then measure both versions in the same way to see what post-quantum security costs on a small device.

## What is in this repository

```
FYP/
├── Non_PQC_VPN/                 classical VPN: ESP32 clients + a laptop gateway
├── Non_PQC_VPN_ESP32_Gateway/   classical VPN with no laptop: one ESP32 is the gateway
├── Non_PQC_VPN_DHT22/           classical VPN sending DHT22 temperature readings
├── Drone_VPN_Demo/              classical VPN carrying a simulated drone's MAVLink to QGroundControl
├── MLKEM512_VPN/                VPN with post-quantum key agreement: Ed25519 + ML-KEM-512
├── PQC_VPN/                     post-quantum VPN: ML-DSA-44 + ML-KEM-512
├── Benchmarking/                all speed tests, for both VPNs
├── PEN_Testing/                 security tests for the post-quantum VPN
├── Drone_Auth_Research/         signature algorithms for drone authentication (research paper)
├── VPN_Applications/            reports on where this VPN could be used
└── requirements.txt             Python packages for the whole project
```

Each VPN folder works on its own. The Arduino IDE only builds the files inside a sketch's own folder, so every ESP32 project has its own copy of the shared code (`AuthManager`, `DeviceIdentity`, `SecureTunnel`). If you change the handshake in one project, change the other copies too.

## Getting started

Make one Python environment for everything, from this folder:

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

Then follow the README of the VPN you want to run.

## Main results (ESP32 at 240 MHz)

| | Classical | Post-quantum |
|---|---|---|
| Sign + verify on the ESP32 | 29 ms (Ed25519) | 69 ms (ML-DSA-44) |
| Key exchange, ESP32's work per handshake | 25 ms (X25519) | 10 ms (ML-KEM-512) |
| Bytes sent in one handshake | 346 | 6,562 |

Post-quantum costs a little more time and many more bytes during the handshake. After the handshake, both versions use the same AES-256-GCM encryption. Details: [Benchmarking](Benchmarking/README.md).

## Where to read more

* [Non_PQC_VPN](Non_PQC_VPN/README.md): how the classical VPN works, and how to run it
* [Non_PQC_VPN_ESP32_Gateway](Non_PQC_VPN_ESP32_Gateway/README.md): the VPN with an ESP32 as the gateway
* [Non_PQC_VPN_DHT22](Non_PQC_VPN_DHT22/README.md): sending sensor readings through the VPN
* [Drone_VPN_Demo](Drone_VPN_Demo/README.md): the VPN protecting a drone link (simulated ArduPilot drone + QGroundControl)
* [MLKEM512_VPN](MLKEM512_VPN/README.md): the classical VPN with ML-KEM-512 instead of X25519
* [PQC_VPN](PQC_VPN/README.md): how the post-quantum VPN works, and how to build and run it
* [Benchmarking](Benchmarking/README.md): every speed test and its results
* [PEN_Testing](PEN_Testing/README.md): the security tests
* [Drone_Auth_Research](Drone_Auth_Research/README.md): the drone authentication study
