# 6. WireGuard on the ESP32: with and without the tunnel

The question for our project: **why not just use an existing VPN on a constrained device?** WireGuard is the smallest mainstream VPN, so it is the strongest rival to test. This test runs real WireGuard on the same ESP32 as tests 4 and 5, measures every KPI **with and without the tunnel in the same run**, and compares the result with our VPN and with TLS. It is the only existing VPN that can be benchmarked on the ESP32 itself (strongSwan and OpenVPN do not build for it, tests 7 and 8), so it is compared with our VPN only, not with the other VPNs.

Be clear about what the answer can be. Classical WireGuard *does* run on an ESP32 (a library exists). So the test does not try to show "it crashes". It measures:

1. **What WireGuard costs on the ESP32**: delay, throughput, handshake, memory, flash, set-up requirements.
2. **What it cannot do there**: no post-quantum keys, no device signature, needs the real time, library stuck on an old core.
3. **Why its post-quantum versions cannot fit**: their keys and messages, compared with the ESP32 limits measured here.

## Results (9 Dec 2026)

3 runs with WireGuard plus 1 run of the same sketch without it; same ESP32 (240 MHz), 2.4 GHz phone hotspot, Windows PC as the server. Full tables: [`results/comparison.md`](results/comparison.md). Graphs: [`results/graphs/`](results/graphs/). Values are the mean over runs ± 95% CI.

| KPI | WireGuard | Our VPN, classical (test 4, same ESP32) |
|---|---:|---:|
| Tunnel set-ups that failed | 1 of 300 | 0 |
| Tunnel up on the ESP32 (median) | 619 ± 8 ms (`wg.begin()` to first packet back) | 86 ± 4 ms (message 1 to message 4) |
| Handshake on the wire (PC capture) | 72 ± 1 ms (PC's share: 1.4 ms) | n/a |
| Clock needed first (NTP) | yes: 1.6–4.5 s per boot | **no** (nonces, no timestamps) |
| Handshake with the clock at 1970 | **failed in all 3 runs** (worked once the clock was fixed) | not affected |
| Handshake bytes | 240 B UDP payload (148 + 92) | 346 B TCP payload (830 B as IP packets) |
| Extra round-trip delay, TCP 64 B / 1023 B (median) | 1.0 / 2.4 ms | 0.3 / 0.7 ms |
| Post-quantum | no (X25519 only) | yes in `PQC_VPN` (ML-KEM-512 + ML-DSA-44) |
| Device authentication | static keys only | Ed25519 / ML-DSA-44 signatures |

WireGuard's own costs on the ESP32 (with vs without the library, same run or same sketch):

| KPI | Result |
|---|---:|
| X25519, one operation, library code | 29.9 ms |
| UDP rate delivered, WireGuard vs no VPN (paired, per run) | lower in all 3 runs: −40 %, −19 %, −19 % |
| TCP upload, WireGuard vs no VPN (paired, per run) | −20 %, −24 %, +10 % (hotspot speed changed between runs) |
| Flash cost of the library (same sketch with and without) | **+24.2 KB** |
| RAM reserved at start-up by the library | **+16.8 KB** |
| Heap per open tunnel | 1.23 KB |
| Heap lost over 100 reconnects | 0 B |

**Findings for the report:**

* **Classical WireGuard runs on the ESP32 and is cheap**: 24 KB flash, 17 KB RAM, ~1–2 ms extra delay, reliable handshakes. Speed and memory are not why it is unsuitable.
* **Most of the 619 ms set-up time is not crypto.** On the wire the handshake takes 72 ms; the rest is the library's start-up and timers. Our VPN's whole classical handshake on the same ESP32 takes 86 ms.
* **It needs the real time.** With the clock at 1970 the PC silently rejected every handshake. A device with no clock (or no internet for NTP) after a reboot cannot connect. Getting the time cost 1.6–4.5 s per boot; our VPN needs no clock.
* **The library is fragile.**
  * It does not build on the current Arduino core (3.x); we had to use 2.0.17.
  * Its `wg.end()` crashes the ESP32 if a TCP connection over the tunnel is still closing (use-after-free: the tunnel's state is freed before its interface is removed). The sketch works around it by waiting for TCP connections to close before `wg.end()`.
* **Its post-quantum versions do not fit** (section 5 of `comparison.md`):
  * One Rosenpass Classic McEliece key (524 KB) is 1.8× the ESP32's whole heap.
  * ML-KEM-512 and ML-DSA-44 messages are larger than one WireGuard packet; our VPN carries them over TCP instead (fig 7).
* **It has no device signature or certificate**, only static keys configured by hand.

**What differed from the plan, and why:**

* **Laptop side on Windows, not Linux.**
  * WireGuard for Windows was the laptop end (10.8.0.1), and the echo server ran with Windows Python; the handshakes were captured with Wireshark's `dumpcap -F pcap`.
  * WSL2 was tried first and does not work: mirrored networking does not pass incoming UDP to WireGuard's kernel socket.
  * Config: `laptop/keys/wgbench.conf`, same keys.
* **Network: phone hotspot.** A 2.4 GHz home router was tried first, but it dropped the ESP32's ARP broadcasts, so the PC could not reach the ESP32 and handshakes failed; those runs were discarded. During each run the PC pinged the ESP32 until the first test started (harmless on the hotspot, needed on the router).

## What is measured

The ESP32 sends the same packets two ways, one right after the other:

```
                 plain UDP/TCP to 192.168.x.x:920x ("direct", no VPN)
  ESP32 ─Wi-Fi─┬───────────────────────────────────────────────────►  laptop: echo_server.py
               └─ WireGuard (UDP 51820) ─► wgbench 10.8.0.1 ──────►   (same program, all addresses)
```

| Test | KPI | Why it matters on a constrained device |
|---|---|---|
| T0 | Wi-Fi join time; **time to get the real time (NTP)** | WireGuard refuses handshakes with an old timestamp, so the device needs the time first |
| T1 | X25519 and ChaCha20-Poly1305 speed (the library's own code) | CPU cost of the handshake and of every packet |
| T2 | 100 tunnel set-ups: **time, failures, heap per tunnel, heap lost per reconnect** | Battery devices reconnect often; leaks add up |
| T3 | **Round-trip time, direct vs WireGuard**, UDP and TCP, 64 and 1023 B, 200 each | Extra delay caused by the VPN |
| T4 | **TCP upload speed, UDP send rate, UDP loss**, direct vs WireGuard | How much the ESP32 can push through the tunnel |
| T5 | Handshake with the clock at 1970, then with the clock fixed | What happens to a device with no clock after a reboot |
| T7 | Heap total / free / peak, largest block, stack, **firmware size** | Memory budget |
| P1 | From a laptop packet capture: **handshake time on the wire, handshake bytes**, retries | The handshake alone, without the library's timers |

Run the sketch once with `WG_ENABLED 0` too. Then **flash cost of WireGuard = flash(with) − flash(without)**.

Same counts as tests 4 and 5 (100 handshakes 2.2 s apart, 200 round trips per size), so the numbers line up.

## What you need

* The same ESP32 as tests 4 and 5, a USB cable, and the same Wi-Fi (phone hotspot).
* The Linux laptop that runs the other gateways, with `wireguard-tools`, `tcpdump` and the FYP `.venv`.
* **Arduino core 2.0.17 for this test only.** The WireGuard library (`WireGuard-ESP32` by Kenta Ida, "ciniml") uses `tcpip_adapter.h`, which arduino-esp32 3.x removed, so it does not compile on our usual core 3.3.12 ([open issue #50](https://github.com/ciniml/WireGuard-ESP32-Arduino/issues)). Step 1 installs 2.0.17 separately, so the other tests keep 3.3.12. Record this in the report. It is a finding in its own right: the go-to embedded WireGuard library is not maintained for the current platform.

---

## Step-by-step

All commands are typed in `FYP/Benchmarking/6_wireguard` unless stated.

### Step 1: a separate Arduino core 2.0.17 with the WireGuard library (once)

Recommended: **arduino-cli with its own folders**. Your Arduino IDE and core 3.3.12 are not touched.

```bash
# install arduino-cli first: https://arduino.github.io/arduino-cli/latest/installation/
export WGCLI="arduino-cli --config-file $HOME/.arduino-wg/arduino-cli.yaml"
arduino-cli config init --dest-dir ~/.arduino-wg
$WGCLI config set directories.data ~/.arduino-wg/data
$WGCLI config set directories.user ~/.arduino-wg/user
$WGCLI config add board_manager.additional_urls https://espressif.github.io/arduino-esp32/package_esp32_index.json
$WGCLI core update-index
$WGCLI core install esp32:esp32@2.0.17
$WGCLI lib install "WireGuard-ESP32@0.1.5"
```

(Alternative: in the Arduino IDE Boards Manager, install esp32 **2.0.17**, and install **WireGuard-ESP32** from the Library Manager. Afterwards, go back to 3.3.12 before running the other tests.)

### Step 2: WireGuard on the laptop

```bash
ip -br addr                                  # find your Wi-Fi interface, e.g. wlo1
bash laptop/setup_wireguard.sh wlo1
```

The script makes the keys, writes `/etc/wireguard/wgbench.conf`, starts the interface `wgbench` (laptop = `10.8.0.1`), opens the firewall if `ufw` is on, writes `esp32_wg_bench/wg_keys.h`, and **prints the laptop IP to put in `config.h`**.

Check: `sudo wg show wgbench` lists one peer with `allowed ips: 10.8.0.2/32`.

### Step 3: the echo server, and a check without the ESP32

Terminal 1, keep it running for the whole test:
```bash
mkdir -p results/wg
python3 laptop/echo_server.py --log results/wg/server_blasts.csv
```
Terminal 2, both must end with `All OK`:
```bash
python3 laptop/echo_server.py --check 127.0.0.1
python3 laptop/echo_server.py --check 10.8.0.1
```

### Step 4: configure and upload the ESP32

1. In [`esp32_wg_bench/config.h`](esp32_wg_bench/config.h): Wi-Fi name and password, and `SERVER_LAN_IP` (printed in step 2). Leave `WG_ENABLED 1`.
2. Compile and upload (close any Serial Monitor first):
   ```bash
   $WGCLI compile --fqbn esp32:esp32:esp32:CPUFreq=240 esp32_wg_bench
   $WGCLI upload  --fqbn esp32:esp32:esp32:CPUFreq=240 -p /dev/ttyUSB0 esp32_wg_bench
   ```
   * If linking fails with `undefined reference to 'x25519'` (or `chacha20poly1305_...`), set `WG_BENCH_LIB_CRYPTO 0` in `config.h` and compile again. Only T1 is skipped.
   * Note the "Sketch uses … bytes" line. T7 records the same number.

### Step 5: measure (3 runs, about 8 minutes each)

Before measuring, set up the same way as for tests 4 and 5: laptop plugged in, **Performance** power mode, Wi-Fi power saving off (`sudo iwconfig wlo1 power off`), ESP32 in the same place.

For each run (`run1`, `run2`, `run3`):

1. Terminal 2, start the packet capture of the WireGuard port:
   ```bash
   sudo tcpdump -i wlo1 -w results/wg/wg_run1.pcap udp port 51820
   ```
2. Terminal 3, save the ESP32 output. This resets the board, so the run starts from the beginning:
   ```bash
   ../../.venv/bin/python ../capture_esp32_bench.py --port /dev/ttyUSB0 --out results/wg --name esp32_wg_run1 --timeout 15
   ```
3. When it prints `BENCHMARK COMPLETE`, stop tcpdump with Ctrl+C.

**A run is good when:**
* the log has `CHECK,direct path OK` and `CHECK,first tunnel OK`;
* `META,clock_synced,yes`;
* `T1,crypto_failures` is 0 (if T1 ran);
* `T2,handshake_failures` is 0 or close to 0. Write down any failures: they are results too.

Keep the echo server running between runs. If you restart `wgbench` between runs, the laptop forgets the last handshake time. That does not change T2–T4, but T5's "wrong clock" result depends on it, so do not restart it during a run.

### Step 6: one run without WireGuard (flash and RAM baseline)

Set `#define WG_ENABLED 0` in `config.h`, upload again, then:
```bash
../../.venv/bin/python ../capture_esp32_bench.py --port /dev/ttyUSB0 --out results/no_wg_build --name esp32_nowg_run1 --timeout 10
```
Then set `WG_ENABLED` back to 1. Put the Wi-Fi placeholders back in `config.h` before committing.

### Step 7: analyze, compare, draw

```bash
for i in 1 2 3; do ../../.venv/bin/python analyze_handshake_pcap.py results/wg/wg_run$i.pcap; done

../../.venv/bin/python compare_wireguard.py \
    --wg results/wg/esp32_wg_run{1,2,3}.csv \
    --pcap results/wg/wg_run{1,2,3}_pcap.csv \
    --plain-build results/no_wg_build/esp32_nowg_run1.csv \
    --vpn ../4_whole_vpn/results/classical/esp32_results_run{1,2,3}.csv \
    --tls ../5_tls_vs_vpn/results/classical/esp32_tls_run1.csv

../../.venv/bin/python make_graphs.py \
    --wg results/wg/esp32_wg_run{1,2,3}.csv \
    --pcap results/wg/wg_run{1,2,3}_pcap.csv \
    --vpn ../4_whole_vpn/results/classical/esp32_results_run{1,2,3}.csv \
    --tls ../5_tls_vs_vpn/results/classical/esp32_tls_run1.csv
```

Outputs (keep all of them, they are the evidence):

| File | What it is |
|---|---|
| `results/wg/esp32_wg_run*.log` / `.csv` | Raw ESP32 output and its `BENCH` lines (every number comes from these) |
| `results/wg/wg_run*.pcap`, `*_pcap.csv` | Packet captures and the handshake numbers taken from them |
| `results/wg/server_blasts.csv` | What the laptop received in each UDP blast |
| `results/comparison.md` | All KPI tables, including **section 5, "why WireGuard does not fit a post-quantum constrained device"** |
| `results/kpi_summary.csv` | The same KPIs as one CSV, ready for Excel, MATLAB or LaTeX `pgfplots` |
| `results/graphs/fig1…fig7*.png` | The graphs (below) |

Finally: `bash laptop/teardown_wireguard.sh`.

## The graphs

| Figure | Shows |
|---|---|
| `fig1_rtt_with_without_wireguard` | Round-trip time, no VPN vs WireGuard, UDP/TCP, 64/1023 B |
| `fig1b_added_delay_wireguard_vs_our_vpn` | Delay each tunnel adds (tunnel minus no tunnel), TCP 64/1023 B: WireGuard vs our VPN (test 4) vs TLS (test 5) |
| `fig2_throughput_with_without_wireguard` | TCP upload and UDP delivered rate, no VPN vs WireGuard |
| `fig2b_tunnel_throughput_wireguard_vs_our_vpn` | Upload speed through the tunnel: no VPN, WireGuard, our VPN (test 4; different method, rough) |
| `fig3_handshake_bytes` | Bytes per handshake: WireGuard vs our VPN (classical and post-quantum) vs TLS |
| `fig4_tunnel_setup` | Bringing a tunnel up: WireGuard (NTP + tunnel up) vs our VPN (no clock needed, connect + handshake) |
| `fig5_heap_per_reconnect` | Free heap over 100 reconnects (memory leak check) |
| `fig6_memory_feasibility` | Measured heap peaks vs one Rosenpass post-quantum key vs the ESP32's whole heap |
| `fig7_pq_sizes_vs_wireguard_packet` | ML-KEM / ML-DSA sizes and our VPN's post-quantum messages vs the one-packet WireGuard limit |

Figures 6 and 7 mix measured values with **published sizes**. The figures say which is which, and so should the report.

## How to read the results (the "why")

| If you see… | It means… |
|---|---|
| Small added delay and modest throughput loss in T3/T4 | WireGuard's *data path* is cheap enough for an ESP32. The problem is not speed. |
| `tunnel_up_time` much longer than the pcap handshake time, spread over a few hundred ms | The library starts handshakes from a periodic timer: a set-up delay that has nothing to do with crypto |
| `ntp_clock_sync_time` > 0, and T5 `tunnel_up_with_clock_1970 = 0` | WireGuard depends on a correct clock. A device without a clock or network time cannot reconnect after a reboot. |
| `heap_lost_per_reconnect` > 0 and a falling line in fig 5 | Memory is not given back on reconnect. A long-running device will eventually run out. |
| Section 5 rows marked **no** | The post-quantum versions (Rosenpass, PQ-WireGuard) need keys or messages that do not fit the ESP32 heap or one WireGuard packet. Adding post-quantum crypto means changing the protocol, which is what our VPN does. |

Do not write a conclusion before the runs are done. The tables are filled from the logs, and the report should quote them, including anything that goes against what we expected.

## Fairness notes and limits

* **Same:** board, counts, timer (`esp_timer`), statistics code and output format as tests 4 and 5. Direct and tunnel paths are measured alternately in one run, so Wi-Fi changes hit both equally.
* **Network:** the WireGuard runs used a 2.4 GHz phone hotspot, like tests 4 and 5, but with a Windows PC as the server (tests 4 and 5: a Linux laptop) and on a different day. Bytes, failures, heap and flash do not depend on this; times next to our VPN and TLS are comparable in size, not to the millisecond.
* **Different core:** WireGuard runs on Arduino core 2.0.17 (ESP-IDF 4.4), our VPN and TLS on 3.3.12 (ESP-IDF 5.x). The with/without-WireGuard comparison is unaffected (same build). Cross-protocol heap and flash are only roughly comparable. Say so in the report.
* **Handshake bytes:** WireGuard's are UDP payload; our VPN's and TLS's are TCP payload, and those two also need a TCP connection set-up that WireGuard does not.
* **Handshake time:** `tunnel_up_time` (ESP32 side) includes the library's timer and one data round trip. `handshake_on_wire_time` (pcap) is the handshake alone, but it starts when message 1 arrives, so it does not include the ESP32 making message 1 (about 3 X25519 operations, see T1). Report both.
* **Not measured here:** energy (needs a power meter such as an INA219 on the ESP32's supply) and CPU load during the stream.
* **No pre-shared key:** WireGuard's optional PSK (sometimes called a post-quantum "hedge") is not used. It needs a secret distributed out of band, so it is not a post-quantum key exchange.

## Published numbers used

| Value | Bytes | Source |
|---|---:|---|
| WireGuard message 1 / message 2 / data overhead | 148 / 92 / 32 | J. A. Donenfeld, *WireGuard: Next Generation Kernel Network Tunnel*, NDSS 2017, section 5.4 |
| WireGuard interface MTU (default) | 1,420 | wg-quick default; the ESP32 library uses the same |
| ML-KEM-512 public key / ciphertext | 800 / 768 | NIST FIPS 203 |
| ML-DSA-44 public key / signature | 1,312 / 2,420 | NIST FIPS 204 |
| Classic McEliece-460896 public key (Rosenpass static key) | 524,160 | Classic McEliece specification; Rosenpass whitepaper |
| PQ-WireGuard: handshake must fit one UDP packet; McEliece keys raise server memory | n/a | Hülsing, Ning, Schwabe, Weber, Zimmermann, *Post-quantum WireGuard*, IEEE S&P 2021 (eprint 2020/379) |

## Files

* `esp32_wg_bench/`: the ESP32 sketch (T0–T7), `config.h`, `wg_keys.example.h` (the real `wg_keys.h` is generated and not committed).
* `laptop/setup_wireguard.sh`, `laptop/teardown_wireguard.sh`: laptop tunnel on and off.
* `laptop/echo_server.py`: echo and sink server for both paths, with `--check` self-test.
* `analyze_handshake_pcap.py`: handshake time and bytes from the capture (P1).
* `compare_wireguard.py`: all KPI tables → `results/comparison.md`, `results/kpi_summary.csv`.
* `make_graphs.py`: the figures → `results/graphs/`.
