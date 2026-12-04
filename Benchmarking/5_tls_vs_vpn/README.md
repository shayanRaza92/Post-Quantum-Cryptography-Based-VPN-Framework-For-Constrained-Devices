# 5. Our VPN vs TLS on the same ESP32

The usual way to secure a device's link today is TLS. So the fair question for our project is: **on the same ESP32 and the same Wi-Fi, how does our VPN compare with TLS?** This test answers it with numbers.

It runs mutual TLS 1.3 (wolfSSL 5.9.4) and measures it exactly like the VPN in [`4_whole_vpn`](../4_whole_vpn/README.md): same board, same counts, same output format.

## What is compared

| | Classical | Post-quantum |
|---|---|---|
| **Our VPN** | `Non_PQC_VPN`: X25519 + Ed25519 | `PQC_VPN`: ML-KEM-512 + ML-DSA-44 |
| **TLS 1.3** (this folder) | X25519 + Ed25519 certificates | ML-KEM-512 + ML-DSA-44 certificates |

Both sides:
* prove who they are (mutual authentication);
* use AES-256-GCM for the messages;
* do a full handshake every time (no session resumption).

TLS needs certificates. One small test CA signs one certificate for the laptop and one for the ESP32. Each side sends only its own certificate. The CA certificate is already stored on both sides, like the registered public keys in our VPN.

## What is measured (on the ESP32)

| Test | What it measures | Same as VPN test |
|---|---|---|
| T1 | Speed of wolfSSL's own crypto on the ESP32 (100 runs each, no network) | Benchmarks 1 and 2 |
| T2 | 100 full handshakes over Wi-Fi: time, bytes sent each way, heap used, failures | B2 |
| T3 | Round-trip time of a TLS message vs a plain TCP message, 64 and 1023 bytes, 200 pairs each | B3 |
| T7 | Heap, stack and firmware size | B7 |

T1 matters because TLS here uses wolfSSL's ML-KEM/ML-DSA code, while our VPN uses mlkem-native/mldsa-native. If one library is faster, T1 shows it, so a difference in handshake time is not wrongly blamed on the protocol.

## How to run

All commands are typed in this folder (`FYP/Benchmarking/5_tls_vs_vpn`).

**One-time setup**

```bash
bash setup_wolfssl.sh                    # downloads wolfSSL, builds the laptop programs, installs the Arduino library
../../.venv/bin/python make_certs.py     # test certificates for both modes, and esp32_tls_bench/certs.h
```

After running `make_certs.py` again, restart the server and upload the sketch again, so both sides have the new keys.

`setup_wolfssl.sh` puts wolfSSL in `~/Arduino/libraries/wolfssl`, with our settings file [`wolfssl_config/user_settings.h`](wolfssl_config/user_settings.h). If you already have a different `wolfssl` library there, move it away first.

**Check on the laptop first** (no ESP32 needed):

```bash
./laptop/build/tls_server --mode pqc &
sleep 1                                                  # give the server a moment to start
./laptop/build/tls_selftest_client --mode pqc --n 20     # must say 20/20 handshakes OK
kill %1
```

**Run on the ESP32** (post-quantum shown; for classical use `--mode classical`, `TLS_MODE_PQC 0` and `results/classical`)

Before measuring, set up the same way as for the VPN test:
* laptop plugged in, in Performance power mode;
* Wi-Fi power saving off: `sudo iwconfig wlo1 power off`;
* ESP32 in the same place as for the VPN runs.

1. Terminal 1, start the server and keep it running:
   ```bash
   ./laptop/build/tls_server --mode pqc --log results/pqc/server_handshakes.csv
   ```
   If the laptop firewall is on, allow ports 9100 and 9101.
2. In [`esp32_tls_bench/config.h`](esp32_tls_bench/config.h), set your Wi-Fi name and password, `SERVER_IP` (the laptop's IP) and `TLS_MODE_PQC 1`.
3. In the Arduino IDE, open `esp32_tls_bench/esp32_tls_bench.ino`. Use the same board settings as the VPN, then upload. The first compile takes a few minutes, because wolfSSL is large.
4. Close the Serial Monitor. Then, in terminal 2, save 3 runs (each takes about 2 minutes):
   ```bash
   mkdir -p results/pqc
   ../../.venv/bin/python ../capture_esp32_bench.py --port /dev/ttyUSB0 --out results/pqc --name esp32_tls_run1 --timeout 15
   ```
   Repeat with `run2` and `run3`. The first lines must say `CHECK,first handshake OK: group ML_KEM_512`.
5. Do the same for classical, then put the placeholders back in `config.h`.

**Compare**

```bash
../../.venv/bin/python compare_tls_vs_vpn.py \
    --vpn-pqc ../4_whole_vpn/results/pqc/esp32_results_run{1,2,3}.csv \
    --tls-pqc results/pqc/esp32_tls_run{1,2,3}.csv \
    --vpn-classical ../4_whole_vpn/results/classical/esp32_results_run{1,2,3}.csv \
    --tls-classical results/classical/esp32_tls_run{1,2,3}.csv | tee results/comparison.md
```

The post-quantum VPN runs in `4_whole_vpn` must be finished first.

## Results: classical (5 Dec 2026)

Classical VPN vs classical mutual TLS 1.3. Both used X25519, Ed25519 and AES-256-GCM, on the same ESP32 and the same Wi-Fi, one run each, on the same day. Table: [`results/comparison_classical_same_day.md`](results/comparison_classical_same_day.md). Graphs: [`results/graphs/`](results/graphs/).

| | Our VPN | Mutual TLS 1.3 |
|---|---:|---:|
| Handshake failures (of 100) | 0 | 0 |
| Bytes per handshake | 346 B | 1,383 B (4 times more) |
| Handshake time, median | 99 ms | 158 ms (1.6 times longer) |
| Handshake time, p95 | 201 ms | 235 ms |
| Extra delay per message vs plain TCP, 64 B / 1023 B | 0.4 / 2.0 ms | 0.9 / 6.1 ms |
| Firmware size | 1,022 KB | 1,117 KB |

wolfSSL's own crypto was about as fast as our VPN's libsodium: Ed25519 sign 10.6 vs 9.4 ms, verify 20.2 vs 19.8 ms. So most of the handshake difference comes from the protocol, mainly the certificates and the extra messages. The extra delay per message may partly come from wolfSSL using software AES (see the notes below).

To remake the graphs: `../../.venv/bin/python make_graphs.py`

## First check on the laptop (not the ESP32)

Bytes sent in one full handshake, measured with the laptop self-test:

| | Our VPN | Mutual TLS 1.3 |
|---|---:|---:|
| Classical | 346 B | 1,383 B |
| Post-quantum | 6,562 B | 14,907 B |

Post-quantum TLS sends more mainly because of certificates. Each ML-DSA-44 certificate is about 4 KB (a 1,312-byte public key plus a 2,420-byte CA signature), and TLS also adds its own handshake messages. Times on the ESP32 will come from the runs above.

## Fairness notes and limits

* **Same:** board, Wi-Fi, algorithms, cipher (AES-256-GCM), number of runs, and the way time is measured. The timer starts when the client starts making its key share.
* **Bytes:** both counts are the bytes the protocol sends over TCP, without TCP/IP headers.
* **Full private keys on both:** Python saves ML-DSA keys as a 32-byte seed only. With that, wolfSSL would rebuild the full key before every signature, costing time and about 28 KB of memory. Our VPN saves the seed, but builds the full 2,560-byte key once at start-up and keeps it in memory (`PQC_VPN/esp32_client/DeviceIdentity.cpp`). So `make_certs.py` gives TLS the full key too, and neither side rebuilds it during a handshake.
* **Low-memory ML-DSA in wolfSSL on the ESP32:** wolfSSL's fast ML-DSA signing needs one free block of about 50 KB. The ESP32 doesn't have a block that size free next to Wi-Fi (the first run failed with "out of memory"). So the ESP32 build uses wolfSSL's low-memory mode: at most 16 KB at once, but signing is about 2 times slower. T1 shows the signing time, and the log prints the largest free memory block. Our VPN's ML-DSA library (mldsa-native) does not need this trade-off, and that is a real difference between the two.
* **Normal-speed X25519/Ed25519 in wolfSSL:** on ESP32 chips, wolfSSL by default forces its "small" X25519/Ed25519 code. On our ESP32 that took 356 ms per X25519 operation, 362 ms per Ed25519 signature and 748 ms per verify, which made a classical TLS handshake take about 3 s. wolfSSL does this because compilers for this chip "have been seen" to turn the normal code into code that is not constant-time. Our VPN's libsodium uses normal-speed code on the same chip, so for a fair speed comparison TLS does too (`FYP_FAST_25519` in `user_settings.h`; `setup_wolfssl.sh` makes wolfSSL respect it). Side result: on an ESP32, the library setting alone changed classical TLS speed by about 30 times.
* **Different crypto libraries:**
  * Handshake crypto: wolfSSL vs mlkem-native/mldsa-native. T1 shows the size of this effect.
  * Message encryption: our VPN uses mbedTLS, which may use the ESP32's AES hardware; wolfSSL here uses software AES. This can make TLS messages a little slower.
* **TLS with certificates** is the normal way TLS is used. TLS can also use raw public keys (RFC 7250), which would be smaller. That is not tested here.
* **Not measured:** security. This test only compares cost (time, bytes, memory). Neither design is formally verified here.

## Files

* `make_certs.py`: test CA and certificates for both modes. The keys are for the lab only and are not committed.
* `laptop/mldsa_full_key.c`: converts an ML-DSA key from seed-only to the full form (used by `make_certs.py`).
* `setup_wolfssl.sh`: gets wolfSSL 5.9.4 (SHA-256 checked) and builds both ends with the same settings.
* `wolfssl_config/user_settings.h`: the wolfSSL settings, shared by the ESP32 and the laptop.
* `laptop/tls_server.c`: mutual-TLS echo server (port 9100) plus a plain TCP echo (port 9101).
* `laptop/tls_selftest_client.c`: laptop check before using the ESP32.
* `esp32_tls_bench/`: the ESP32 sketch (tests T1, T2, T3, T7) and `config.h`.
* `compare_tls_vs_vpn.py`: puts the VPN and TLS results side by side.
* `make_graphs.py`: makes the graphs in `results/graphs/`.
