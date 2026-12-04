# 4. Whole-VPN benchmark: classical vs post-quantum

The other tests time one algorithm at a time. This one tests the finished VPN, on a real ESP32 over real Wi-Fi and on the laptop gateway. Both VPNs are measured with the same code, so the results can be compared directly.

> **Status (4 Dec 2026):** being re-run after the library upgrade (mlkem-native and mldsa-native v2.1.0, Python `cryptography` 51.0.0). The classical ESP32 runs in `results/classical/` are still valid. The results will be added here when the re-run is finished.

One copy of each script serves both VPNs: `--vpn classical` uses `Non_PQC_VPN/laptop_server`, and `--vpn pqc` uses `PQC_VPN/laptop_server`. Results go to `results/classical/` and `results/pqc/`.

## What is measured

**Part A: on the ESP32, over Wi-Fi (tests B0-B7)**

| Test | What it measures |
|---|---|
| B0 | Known-answer tests: every algorithm gives the published answer |
| B1 | AES-256-GCM time per message (64, 256 and 1,023 bytes), no network |
| B2 | 100 full handshakes: time, bytes sent, failures |
| B3 | Extra delay from the VPN: a plain message and a VPN message sent one after the other, 200 times per size |
| B4 | Most data per second (30 s), and whether a steady 102.4 kbps stream gets through |
| B5 | 20 rekeys: time from request to new keys in use |
| B6 | CPU use: idle, normal use, and during the stream |
| B7 | Heap, stack and program size |

**Part B: the gateway on the laptop (tests L0-L6)**

| Test | What it measures |
|---|---|
| L0 | Known-answer tests on the laptop |
| L1 | The gateway's crypto work per handshake, step by step |
| L2 | AES-256-GCM time per message |
| L3 | 100 handshakes with a simulated ESP32 |
| L4 | 20 rekeys |
| L5 | 1 to 40 devices connecting at the same moment: how many get in |
| L6 | 1 to 40 connected devices sending at once: messages per second, reply time |

**Part C:** `compare_gateway_crypto.py` measures the classical and post-quantum gateway crypto taking turns for 6 rounds, so both see the same laptop conditions.

**Part D:** `reference_cross_check.py` checks our ML-KEM-512 and ML-DSA-44 libraries against kyber-py and dilithium-py with 1,000 random inputs. Keys, ciphertexts, secrets and signatures must match byte for byte (9,000 checks).

For every time we report the median and p95, not only the mean. On Wi-Fi, a few slow messages would pull a mean up.

## How to run

Before measuring: plug the laptop in, set **Performance** power mode, and turn Wi-Fi power saving off (`sudo iwconfig wlo1 power off`). Keep the ESP32 in the same place for both VPNs.

All commands below are typed in this folder.

1. Terminal 1, start the gateway in benchmark mode. This also starts a plain echo server to compare against:
   ```bash
   ../../.venv/bin/python gateway_benchmark.py --vpn pqc --serve
   ```
2. In `PQC_VPN/esp32_client/config.h`, set `#define BENCHMARK_MODE 1`, your Wi-Fi name and password, and `GATEWAY_IP`. Upload `esp32_client`.
3. Terminal 2, save 3 runs (about 10 minutes each):
   ```bash
   ../../.venv/bin/python ../capture_esp32_bench.py --port /dev/ttyUSB0 --out results/pqc --name esp32_results_run1
   ```
   Repeat with `run2` and `run3`. Afterwards set `BENCHMARK_MODE` back to 0 and put the placeholders back in `config.h`.
4. Laptop tests, 3 runs per VPN (about 2 minutes per run):
   ```bash
   bash run_laptop_3x.sh pqc
   bash run_laptop_3x.sh classical
   ```
5. Combine the runs, compare, cross-check and draw the graphs:
   ```bash
   ../../.venv/bin/python aggregate_runs.py esp32 --classical results/classical/esp32_results_run{1,2,3}.csv --pqc results/pqc/esp32_results_run{1,2,3}.csv
   ../../.venv/bin/python aggregate_runs.py laptop --classical results/classical/laptop_gateway_results_run{1,2,3}.csv --pqc results/pqc/laptop_gateway_results_run{1,2,3}.csv
   ../../.venv/bin/python compare_gateway_crypto.py --rounds 6 | tee results/gateway_crypto_comparison.md
   ../../.venv/bin/python reference_cross_check.py --trials 1000 | tee results/reference_cross_check.txt
   ../../.venv/bin/python make_graphs.py
   ```

For the classical VPN, do the same with `--vpn classical` and `Non_PQC_VPN/esp32_client`.

## Files

* `gateway_benchmark.py`: the laptop tests (Part B). `--serve` runs the gateway for Part A, and `--l1-json` is used by Part C.
* `run_laptop_3x.sh`: runs Part B three times. It refuses to run on battery.
* `aggregate_runs.py`: combines the 3 runs (mean ± 95% confidence interval).
* `compare_gateway_crypto.py`, `reference_cross_check.py`: Parts C and D.
* `make_graphs.py`: makes the graphs in `results/graphs/`.
* `benchmark_report.tex`: the full report (LaTeX source).
* ESP32 side: `SystemBenchmark.*`, `KnownAnswerTests.*` and `VpnLog.*` in each VPN's `esp32_client/`.
