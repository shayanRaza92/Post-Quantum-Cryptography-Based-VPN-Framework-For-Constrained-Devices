# Benchmarking (both VPNs)

All speed tests of the project are in this folder. The VPN folders only hold the VPN code. The ESP32 side of the whole-VPN test lives in each VPN's own `esp32_client/` (`SystemBenchmark.*`), because it has to run the real VPN code.

```
Benchmarking/
├── capture_esp32_bench.py       resets the ESP32 and saves its output to a .log
├── tools/
│   ├── analyze_bench.py         works out the statistics and graphs from a .log
│   └── make_kat_vectors.py      makes the known-answer test data (only needed if a library changes)
├── arduino_libraries/
│   ├── CryptoBench/             the shared test code: same method for every test
│   ├── MLKEM_Levels/            ML-KEM-512/768/1024 (mlkem-native v2.1.0)
│   └── MLDSA_Levels/            ML-DSA-44/65/87 (mldsa-native v2.1.0)
├── 1_authentication/            signatures: Ed25519 vs ML-DSA-44, and the classical options
├── 2_key_exchange/              key exchange: X25519 vs ML-KEM, and the classical options
├── 3_mldsa_levels/              ML-DSA-44 vs 65 vs 87
├── 4_whole_vpn/                 the whole VPN over Wi-Fi, classical vs post-quantum
├── 5_tls_vs_vpn/                our VPN vs mutual TLS 1.3 (wolfSSL) on the same ESP32
├── 6_wireguard/                 WireGuard on the ESP32, with vs without the tunnel, next to our VPN; why it doesn't fit PQC
├── 7_strongswan/                strongSwan 6.1 (IKEv2 + ML-KEM) in Docker vs the ESP32 limits and our VPN; why it cannot run there
└── 8_openvpn/                   OpenVPN 2.7 (TLS 1.3, ML-KEM + ML-DSA-44 certificates) in Docker vs the ESP32 limits and our VPN
```

## Results so far (ESP32 at 240 MHz, median of 1,000 runs)

Every algorithm passed its known-answer test, and all 1,000 runs of every algorithm gave correct results.

**Signatures (ms)**

| Algorithm | Make key | Sign | Verify | Signature |
|---|---:|---:|---:|---:|
| Ed25519 | 7.8 | 9.4 | 19.8 | 64 B |
| ML-DSA-44 | 13.1 | 55.5 | 13.4 | 2,420 B |
| ECDSA P-256 | 147 | 159 | 315 | 69-72 B |
| RSA-3072 | 14,064 | 387 | 1.8 | 384 B |

**Key exchange: the ESP32's work in one handshake (ms)**

| ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 | X25519 | ECDH P-256 | DH-3072 |
|---:|---:|---:|---:|---:|---:|
| 9.6 | 15.2 | 22.4 | 25.2 | 322 | 637 |

Details are in each folder's README and in its `results/` folder.

## Setup (once)

1. Python, from the `FYP` folder:
   ```bash
   python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
   ```
2. Copy the Arduino libraries (from this folder):
   ```bash
   cp -r ../PQC_VPN/arduino_libraries/MLKEM512 ../PQC_VPN/arduino_libraries/MLDSA44 arduino_libraries/* ~/Arduino/libraries/
   ```
3. Arduino IDE: board **ESP32 Dev Module**, CPU **240 MHz**, esp32 core **3.3.12**.

## Running an algorithm test

1. Upload the sketch. The exact save command is written at the top of every `.ino` file.
2. Close the Serial Monitor (only one program can use the port).
3. Save the run, then analyze it. Example, from this folder:
   ```bash
   ../.venv/bin/python capture_esp32_bench.py --port /dev/ttyUSB0 --out 1_authentication/results --name auth_pqc_run1 --timeout 30
   ../.venv/bin/python tools/analyze_bench.py 1_authentication/results/auth_pqc_run1.log
   ```

The capture script resets the board and stops by itself at `BENCHMARK COMPLETE`. It never overwrites a file, so give a new run a new name (`_run2`). The analyzer writes `results.md`, CSV files and graphs into a folder next to the log.

A run is good when every `KAT` line says `PASS`, every `CHECK` line says `0_wrong`, and the analyzer ends with `All checks passed`.

The whole-VPN test needs the laptop and Wi-Fi too. See [`4_whole_vpn/README.md`](4_whole_vpn/README.md).
