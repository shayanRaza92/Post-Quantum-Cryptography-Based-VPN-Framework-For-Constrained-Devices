# 8. OpenVPN (TLS 1.3) in Docker, and why it cannot run on the ESP32

Same method as test 7: the VPN runs between two Docker containers on the PC, because it cannot
run on the ESP32. We measure what it would cost there (bytes on the link, packets, memory, code
size) and set it against the ESP32's limits and against our VPN on the same ESP32.

OpenVPN is **not compared with the other existing VPNs**. The point is to show, factor by factor,
why OpenVPN does not fit a constrained device and what our VPN does instead. The ESP32 and our-VPN
figures all come from [`../tools/our_vpn_reference.py`](../tools/our_vpn_reference.py) (heap and
our classical VPN measured on the ESP32 in test 4; both our firmware builds compiled with
arduino-esp32 3.3.12; our post-quantum handshake from its message sizes).

OpenVPN 2.7.10 with OpenSSL 3.5.10 (Alpine edge) can do **both** post-quantum key exchange
(ML-KEM, via TLS 1.3 groups) **and** post-quantum authentication (ML-DSA-44 certificates), like our
post-quantum VPN (ML-KEM-512 + ML-DSA-44). That makes the `full_pq` mode below the like-for-like
case.

| Mode | TLS 1.3 key exchange (`tls-groups`) | Certificates |
|---|---|---|
| `classical` | X25519 | Ed25519 |
| `hybrid_mlkem768` | X25519MLKEM768 (hybrid) | Ed25519 |
| `pq_mlkem768` | MLKEM768 | Ed25519 |
| `pq_mlkem512` | MLKEM512 | Ed25519 |
| `full_pq` | MLKEM512 | **ML-DSA-44** |

The server log confirms each mode, e.g. `peer certificate: 10496 bits ML-DSA-44 … key agreement: MLKEM512`.

## What happens if you try OpenVPN on the ESP32

It does not build. The real OpenVPN 2.7.10 source was compiled with the ESP32 compiler the Arduino IDE
installs today (arduino-esp32 3.3.12, ESP-IDF 5.5.5, GCC 14.2.0; the core our VPN is built with), with both
crypto back-ends (mbedTLS, which the ESP32 ships, and OpenSSL, the only one with ML-KEM / ML-DSA), and in the
Arduino IDE:

* **0 of 22 files compile as-is** with either back-end: every file stops at `<err.h>`, which ESP-IDF lacks.
* With the missing headers replaced by empty files, only 6 (mbedTLS) or 4 (OpenSSL) plain helper files
  compile. The rest need Linux's `tun` device, netlink routes, `epoll`, IPv6 socket extras and privilege
  functions, or OpenSSL (28 / 172 functions missing).
* The Arduino IDE build stops at the first OpenVPN file, with and without OpenVPN's own build options.
* Even a full port would not be post-quantum: the ESP32's mbedTLS 3.6.6 has no ML-KEM or ML-DSA.

(The older arduino-esp32 core 2.0.17 is installed on this PC only because the WireGuard-ESP32 library of
test 6 does not build on core 3.x. It is not used here.)

Details: [esp32_compile_attempt/README.md](esp32_compile_attempt/README.md).

## Results (6–7 Dec 2026)

5 modes × 3 runs × 100 connections = 1,500 connections, **0 failed**. Full tables:
[results/comparison.md](results/comparison.md); graphs in [results/graphs/](results/graphs/).
Our VPN, captured the same way on the same PC (all IP packets, MTU 1,500, TCP set-up included): classical
830 B in 9 packets (346 B of payload in 4 messages), post-quantum (ML-KEM-512 + ML-DSA-44) 7,358 B in
15 packets (6,562 B of payload in 4 messages). Our VPN's handshake time on the same PC: **3.2 ms**
classical, **5.1 ms** post-quantum (see below).

| | X25519 / Ed25519 | X25519+ML-KEM-768 | ML-KEM-768 | ML-KEM-512 | ML-KEM-512 / ML-DSA-44 |
|---|---|---|---|---|---|
| Handshake bytes on the link | 4,197 B | 6,581 B | 6,516 B | 5,691 B | **27,056 B** |
| Handshake packets (control + ACK) | 14 | 16 | 16 | 14 | **46** |
| Largest packet / IP fragments | 1,250 B / 0 | 1,250 B / 0 | 1,250 B / 0 | 1,250 B / 0 | 1,250 B / 0 |
| Handshake on the wire (PC) | 11.4 ms | 12.6 ms | 12.7 ms | 12.3 ms | 16.5 ms |
| `openvpn` start → tunnel up (PC) | 29.1 ms | 30.9 ms | 31.7 ms | 31.8 ms | 34.8 ms |
| Client private memory (RssAnon) | 1,536 KB | 1,536 KB | 1,536 KB | 1,536 KB | 1,664 KB |
| Data overhead per packet | 56 B | 56 B | 56 B | 56 B | 56 B |
| Added ping delay through the tunnel | 0.65 ms | 0.65 ms | 0.66 ms | 0.64 ms | 0.65 ms |

What it means for the ESP32:

* **Flash:** the `openvpn` binary alone is 0.83 MB (63 % of the ESP32's 1.31 MB app partition);
  with OpenSSL (needed for ML-KEM / ML-DSA) it is 6.68 MB, **5.1× the partition**. Our VPN's whole
  post-quantum firmware (Wi-Fi, TCP/IP, ML-KEM-512, ML-DSA-44, benchmark code) is 1.06 MB, 81 %.
* **RAM:** the client's private memory alone (1.5–1.7 MB) is **6×** the ESP32's whole heap (283,332 B,
  test 4); the server's is 8.7×. Our classical VPN's whole program peaks at 129,788 B (46 % of the heap).
* **Bytes on the air:** with the same algorithms as our post-quantum VPN (ML-KEM-512 + ML-DSA-44)
  OpenVPN's handshake is 27,056 B in 46 packets; ours is 7,358 B in 15 packets, **3.7× smaller**. Even
  OpenVPN's classical handshake (4,197 B) is 5.1× our classical one (830 B). ML-KEM itself adds only
  ~1.5–2.4 KB; the TLS ML-DSA certificate chain (each certificate ≈ 4 KB) is what makes it big. Our VPN
  sends one ML-DSA-44 signature per side (2,420 B); the public keys are registered in advance, so no
  certificate chain crosses the air.
* **No IP fragmentation:** OpenVPN cuts the TLS data into control packets of at most 1,250 B and
  acknowledges each one, so even the 27 KB handshake never exceeds the MTU. The price is more packets
  and round trips (46 packets instead of our 15).
* **Data channel:** 56 B per packet (outer IP/UDP 28 B + opcode/peer-id 4 B + 64-bit packet ID 8 B
  + GCM tag 16 B), the same in every mode: post-quantum only changes the handshake.
* **Handshake time on the same PC:** with the same algorithms (ML-KEM-512 + ML-DSA-44) OpenVPN takes
  16.5 ms on the wire, our VPN 5.1 ms (3.2× faster); classical 11.4 ms vs 3.2 ms. These are PC times, not
  ESP32 times.
* **Why handshake time is compared on the PC, not on the ESP32.** OpenVPN cannot run on the ESP32, so its only possible timing is on a PC. Our VPN's ESP32 times (test 4) come from a 240 MHz microcontroller over Wi-Fi, so putting them next to OpenVPN's would compare two computers, not two protocols. Instead our VPN was timed the same way as OpenVPN: the real gateway code and a simulated ESP32 that speaks the ESP32's exact protocol, in Linux (WSL2 Ubuntu) on the same PC, 3 runs × 100 handshakes per build ([`../tools/run_our_vpn_pc_handshake.sh`](../tools/run_our_vpn_pc_handshake.sh), results in `../tools/our_vpn_pc_handshake.csv`). The measure favours OpenVPN: its time is from the first to the last handshake packet (pcap), while ours starts at the client's TCP connect (TCP set-up and the client's first key generation included) and ends at the check of the final tag; and our gateway is Python (crypto in C) while OpenVPN is C. Both handshakes' bytes and packets
  are whole IP packets captured with tcpdump (ours on the loopback with MTU 1,500 and segmentation offloads
  off, `../tools/our_vpn_pc_wire.csv`).

![handshake bytes](results/graphs/fig1_handshake_bytes.png)
![code size](results/graphs/fig2_code_size_vs_esp32.png)
![memory](results/graphs/fig3_memory_vs_esp32.png)
![time](results/graphs/fig4_handshake_time_by_mode.png)
![packets](results/graphs/fig5_handshake_packets.png)

### Notes on the measurement

* **Harness fix.** The first full run reported 4 failures out of 1,500. In each, the OpenVPN log shows
  the handshake, `PUSH_REPLY` and `tun0` up; the bug was in `bench_loop.py` (`select()` on the pipe
  followed by `readline()` missed the last line when Python had already buffered it). It now reads the
  pipe with `os.read`, every wait has a time limit, and the 4 affected runs (classical 2, full_pq 1,
  pq_mlkem512 1 and 2) were measured again: 0 failures. See `results/rerun_after_harness_fix_console.log`.
* **98–100 connections per pcap.** The pcap analysis ends a handshake at the first data packet. A few
  connections (≤ 2 per run) were closed before any data packet was sent; they are complete handshakes
  but are left out of the pcap statistics.
* `openvpn start → tunnel up` includes reading the config, loading the certificates and setting up `tun0`;
  the pcap time is the handshake on the wire only.
* One connection = `openvpn` start → "Initialization Sequence Completed" → (ping, middle connection only)
  → SIGTERM with `explicit-exit-notify` → 0.5 s pause.

## Step-by-step: run OpenVPN and talk through the VPN

You need **Docker Desktop** running. Open **Git Bash** or **PowerShell** in `Benchmarking/8_openvpn`.

**Quick version (everything automatic):**

```bash
python run_benchmark.py                 # builds, starts, 5 modes x 3 runs x 100 connections (~45 min)
python analyze_openvpn_pcap.py results/*/*_run?.pcap
python compare_openvpn.py               # results/comparison.md + kpi_summary.csv
python make_graphs.py                   # results/graphs/*.png
python run_benchmark.py --down          # remove the containers and network when done
```

(PowerShell does not expand `results/*/*_run?.pcap`; use
`python analyze_openvpn_pcap.py (Get-ChildItem results\*\*_run?.pcap).FullName`.)

**By hand, to see each step.** In Git Bash put `MSYS_NO_PATHCONV=1` in front of `docker exec`
commands so paths like `/etc/...` are not turned into Windows paths.

1. **Build the image.**
   `docker build -t pqc-bench/openvpn:2.7 -f docker/Dockerfile .`
   *Alpine Linux with OpenVPN 2.7, OpenSSL 3.5, tcpdump and Python. Both ends use the same image.*

2. **Make a private network.**
   `docker network create --subnet 172.31.0.0/24 pqc-ovpn-net`
   *A virtual LAN inside Docker.*

3. **Start the two ends.**
   ```bash
   docker run -d --name pqc-ovpn-srv --hostname srv --network pqc-ovpn-net --ip 172.31.0.10 --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun pqc-bench/openvpn:2.7
   docker run -d --name pqc-ovpn-cl  --hostname cl  --network pqc-ovpn-net --ip 172.31.0.20 --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun pqc-bench/openvpn:2.7
   ```
   *`/dev/net/tun` gives each container the virtual network card OpenVPN uses (`tun0`); `NET_ADMIN`
   lets OpenVPN give it an address and routes.*

4. **Make the certificates.**
   ```bash
   docker exec pqc-ovpn-srv /bench/gen_certs.sh /certs/ed25519 ed25519
   docker exec pqc-ovpn-srv /bench/gen_certs.sh /certs/mldsa44 mldsa44
   ```
   *A small CA plus a server and a client certificate, once with Ed25519 and once with post-quantum
   ML-DSA-44. Look at one: `docker exec pqc-ovpn-srv openssl x509 -in /certs/mldsa44/server.crt -noout -text`
   ("Public Key Algorithm: ML-DSA-44", ~1.3 KB public key, ~2.4 KB signature).*
   Copy the client's three files across (via your PC; the client never gets the server's key):
   ```bash
   docker exec pqc-ovpn-cl mkdir -p /certs/ed25519
   for f in ca.crt client.crt client.key; do docker cp pqc-ovpn-srv:/certs/ed25519/$f .; docker cp $f pqc-ovpn-cl:/certs/ed25519/$f; rm $f; done
   ```
   (same with `mldsa44` for the full post-quantum mode).

5. **Write the configs and start the server.** Easiest: `python run_benchmark.py --set-mode hybrid_mlkem768`
   (does steps 1–5 for you and leaves the server running). The configs it writes are
   `server_conf()` / `client_conf()` in `run_benchmark.py`; the important lines:
   * `tls-version-min 1.3` — *the control channel is TLS 1.3 (needed for ML-KEM groups).*
   * `tls-groups X25519MLKEM768` — *the key exchange. `X25519` = classical, `X25519MLKEM768` = hybrid,
     `MLKEM768` / `MLKEM512` = post-quantum only. Both ends must allow the same group.*
   * `ca` / `cert` / `key` — *the certificates from step 4; `/certs/mldsa44/...` for full post-quantum.*
   * `data-ciphers AES-256-GCM` — *how the data packets are encrypted.*
   * server: `server 10.9.0.0 255.255.255.0` — *the tunnel network; the server is 10.9.0.1 and gives the
     client 10.9.0.2 in the PUSH_REPLY.*
   * client: `remote 172.31.0.10 1194`, `remote-cert-tls server` — *where the server is, and check that
     its certificate really is a server certificate.*

6. **Ping without the VPN first.** `docker exec pqc-ovpn-cl ping -c 5 172.31.0.10`

7. **Connect** (keep this terminal open; it shows the log live):
   `docker exec -it pqc-ovpn-cl openvpn --config /etc/openvpn/client.conf`
   *You see the TLS handshake, `key agreement: X25519MLKEM768`, `PUSH: Received control message:
   'PUSH_REPLY,...ifconfig 10.9.0.2...'`, `TUN/TAP device tun0 opened` and finally
   **`Initialization Sequence Completed`**: the tunnel is up.*

8. **Talk through the VPN** (second terminal):
   `docker exec pqc-ovpn-cl ping -c 5 10.9.0.1`
   *10.9.0.1 is the server's tunnel address, so this goes through `tun0`, encrypted. Compare the times
   with step 6.*

9. **Close the tunnel:** press **Ctrl+C** in the terminal of step 7. *The client tells the server it is
   leaving (`explicit-exit-notify`) and removes `tun0`.*

10. **Clean up:** `python run_benchmark.py --down` (the image stays).

## Demo for screenshots: watch what happens in the background

```bash
python run_benchmark.py --set-mode full_pq            # server running with ML-KEM-512 + ML-DSA-44
```
Then, each in its own terminal:

| Terminal | Command | What you see |
|---|---|---|
| 1 server log | `docker exec pqc-ovpn-srv tail -f /var/log/openvpn-server.log` | client arrives, `peer certificate: … ML-DSA-44`, `key agreement: MLKEM512`, `SENT CONTROL … PUSH_REPLY` |
| 2 packets | `docker exec pqc-ovpn-cl tcpdump -n -i eth0 udp port 1194` | ~46 handshake packets (≤ 1,250 B each), then the small data packets |
| 3 client | `docker exec -it pqc-ovpn-cl openvpn --config /etc/openvpn/client.conf` | handshake, `Initialization Sequence Completed` |
| 4 traffic | `docker exec pqc-ovpn-cl ping -c 5 10.9.0.1` | pings through the tunnel; terminal 2 shows 140-byte packets |
| 5 inside the tunnel | `docker exec pqc-ovpn-cl tcpdump -n -i tun0` | the same pings in clear, before encryption |

Repeat with `--set-mode classical` to compare: terminal 2 shows 14 handshake packets instead of 46.

## Files

| File | What it does |
|---|---|
| `docker/Dockerfile` | the image (Alpine edge, OpenVPN 2.7, OpenSSL 3.5, tcpdump, Python) |
| `container_scripts/gen_certs.sh` | CA + server + client certificates, Ed25519 or ML-DSA-44 |
| `container_scripts/bench_loop.py` | runs in the client: N × connect → ping → disconnect, prints `BENCH`/`CYCLE` lines |
| `run_benchmark.py` | host side: containers, configs, tcpdump, runs, copies results; `--set-mode`, `--down`, `--first-run` |
| `analyze_openvpn_pcap.py` | handshake bytes / packets / time per connection from the pcap |
| `compare_openvpn.py` | `results/kpi_summary.csv` and `results/comparison.md` (against the ESP32's limits and our VPN) |
| `make_graphs.py` | `results/graphs/fig1`–`fig5` |
| `results/<mode>/` | per run: `.log`, `.csv`, `_cycles.csv`, `_memory.csv`, `.pcap`, `_pcap.csv`, `_handshakes.csv`, `_server.log` |
| `results/footprint.csv` | bytes on disk of `openvpn` and every library it links |
| `esp32_compile_attempt/` | OpenVPN source vs the ESP32 compilers and the Arduino IDE |
| `.gitattributes` | keeps Unix line endings for files used inside the containers |
