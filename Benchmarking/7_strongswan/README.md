# 7. strongSwan (IKEv2/IPsec) in Docker, and why it cannot run on the ESP32

Test 6 showed that WireGuard runs on the ESP32 but has no post-quantum mode. strongSwan is the main open-source IPsec VPN, and version 6 **does** offer post-quantum key exchange (ML-KEM). This test asks two questions:

1. **Can strongSwan run on the ESP32?** No. It does not reach the board at all (see below).
2. **What would it cost?** We run it in its normal home (Linux, here in two Docker containers) and measure handshake bytes, messages, time, RAM and code size for four key-exchange modes. We then set those numbers against the ESP32 limits measured in test 6.

## What happens if you try strongSwan on the ESP32

You never get as far as an error *on the board*. The ESP32 doesn't stall, quit or print anything, because **no firmware can be built**. strongSwan is written for a full operating system (Linux, BSD, macOS, Windows), and the ESP32 runs a small real-time OS (FreeRTOS/ESP-IDF) that lacks what strongSwan needs:

| strongSwan needs | ESP32 (ESP-IDF) has |
|---|---|
| The kernel's IPsec engine (Linux XFRM through netlink) to encrypt packets | no IPsec engine, no netlink |
| Plugins loaded from files at start-up (`dlopen`) | no dynamic loading, no file system for code |
| Config files, a control socket (`swanctl` talks to `charon` over a Unix socket) | no Unix sockets, no processes |
| OpenSSL 3.5 for ML-KEM (5 MB of code) | 1.31 MB for the *whole* program |
| About 2,600 KB of private RAM (measured below) | 180 KB free heap |

So the honest answer is that it fails **at build time**. A port would mean rewriting the IPsec data path, the plugin system and the control interface, which amounts to writing a different VPN.

### We tried: real strongSwan 6.1.0 source through the ESP32 compiler

[`esp32_compile_attempt/`](esp32_compile_attempt/) compiles 20 key strongSwan source files, one at a time, with **the same compiler, flags and ESP-IDF 4.4.7 headers that built the WireGuard firmware** in test 6 (`xtensa-esp32-elf-gcc` 8.4.0, arduino-esp32 core 2.0.17). The files cover the IKE engine, the plugins needed to run at all, ML-KEM, and `charon`'s `main()`. Full table: [`esp32_compile_attempt/summary.md`](esp32_compile_attempt/summary.md). Every compiler message is in [`logs/`](esp32_compile_attempt/logs/).

| Pass | What we did | Files compiled |
|---|---|---:|
| 1 | The source as it is | **0 of 20** |
| 2 | Each missing header replaced by an empty file (19 headers needed this) | **0 of 20** |
| 3 | As pass 2, plus strongSwan's `err_t` type renamed | 12 of 20 |

* **Pass 1: nothing compiles.** Every file stops at the first `#include` the ESP32 SDK doesn't have: `poll.h` (15 files), `sys/utsname.h` (3), `sys/mman.h` (1), `syslog.h` (1). These come in through strongSwan's common header (`utils.h`), so even a plain linked list can't be built.
* **Pass 2: 19 headers are missing in total.** Among them: `dlfcn.h` (plugin loading), `linux/xfrm.h`, `linux/netlink.h`, `linux/rtnetlink.h` and `linux/ipsec.h` (the Linux kernel's IPsec and routing interfaces), `syslog.h`, `sys/mman.h`, `sys/prctl.h`, and `openssl/evp.h`. With empty stand-ins, all 20 files still fail. The compiler reports **35 missing functions and macros** (e.g. `dlopen`, `mmap`, `openlog`, `prctl`, `uname`, `NLMSG_DATA`) and **166 missing constants and types** (e.g. `XFRM_MSG_NEWSA`, `NLM_F_REQUEST`, `IPPROTO_ESP`, `IPV6_PKTINFO`, `LOG_DAEMON`).
* **A name clash in every file:** strongSwan's `err_t` (an error string) and the ESP32 network stack's `err_t` (lwIP's error code) are different types with the same name. Pass 3 renames strongSwan's to see what's left.
* **Pass 3: the IKE logic is portable C, the parts that touch the OS are not.** The 12 files that compile include the list, proposal parser, IP address, thread, lock, scheduler, IKE_SA_INIT and receiver code. Caveats:
  * The `openssl_kem.c` (ML-KEM) result is empty: without OpenSSL, all of its ML-KEM code is removed by `#if`. ESP-IDF ships mbedTLS, which has no ML-KEM.
  * The Unix-socket files (`stream_unix.c`, `vici_socket.c`) compile, but the ESP32's network stack has no Unix sockets, so `swanctl` could never talk to `charon`.
  * `thread.c` compiles only with `gettid` undeclared, so linking would fail.
* **The 8 files that still fail are the ones that make strongSwan a VPN on an OS:**
  * the kernel IPsec/XFRM plugin (`kernel_netlink_ipsec.c`): **400+ errors**, the compiler stopped at its 400 limit;
  * routes and addresses over netlink (`kernel_netlink_net.c`): 173 errors;
  * the IKE UDP socket (`socket_default_socket.c`): IPv6 packet info is missing;
  * plugin loading (`dlopen`), file mapping (`mmap`), syslog, Linux capabilities (`prctl`), and `charon.c` itself.

**Conclusion.** The ESP32 never gets a firmware image, so there is nothing to flash and nothing to run. Even after stubbing headers and fixing the name clash, the encryption of the actual packets fails, because it is done by the Linux kernel (XFRM), which the ESP32 doesn't have. That would have to be rewritten, together with the plugin loader, the control socket and the ML-KEM backend.

To repeat it: get the source (`wget https://download.strongswan.org/strongswan-6.1.0.tar.bz2`), run `./configure` on Linux to create `config.h` (we used a throw-away `alpine:edge` container), then `python esp32_compile_attempt/compile_on_esp32.py <path to strongswan-6.1.0>`. The script reads the compiler path and flags from the arduino-esp32 core 2.0.17 installed for test 6 (`--core` to point elsewhere). One adjustment is made: `HAVE_INT128` is undone, because `config.h` came from 64-bit Linux and the ESP32 is 32-bit.

## Results (6 Dec 2026)

strongSwan **6.1.0** (Alpine edge, OpenSSL 3.5), two containers on one Windows PC. 4 modes × 3 runs × 100 handshakes = **1,200 handshakes, 0 failed**. Full tables: [`results/comparison.md`](results/comparison.md). Graphs: [`results/graphs/`](results/graphs/). Values are the mean over 3 runs.

| | WireGuard (ESP32, test 6) | X25519 (classical) | X25519 + ML-KEM-512 | X25519 + ML-KEM-768 | ML-KEM-768 only |
|---|---:|---:|---:|---:|---:|
| Handshake messages | 2 | 4 | 6 | 6 | 4 |
| Handshake bytes on the link | 296 | 1,772 | 3,558 | 4,262 | 3,980 |
| Largest packet | 176 | 644 | 893 | 1,277 | **1,412** (MTU 1,500) |
| Handshake on the wire (PC, median) | n/a | 4.8 ms | 6.0 ms | 6.3 ms | 4.3 ms |
| Failed handshakes | 0/300 | 0/300 | 0/300 | 0/300 | 0/300 |
| Post-quantum key exchange | no | no | yes | yes | yes |
| Post-quantum authentication | no | no | **no** | **no** | **no** |

| Resource | strongSwan | ESP32 limit (test 6) |
|---|---:|---:|
| charon private RAM (heap + stacks) after 100 handshakes | **2,600–2,645 KB** (all modes) | 180 KB free heap → **15× too much** |
| charon resident RAM (incl. shared libraries) | 9,600–9,728 KB | **54×** |
| Code: charon + its 2 libraries | 1.01 MB | 1.31 MB app partition (77 % used before plugins) |
| + the 11 plugins this test needs | 1.54 MB | **117 %**: already does not fit |
| + OpenSSL libcrypto (needed for ML-KEM) | 6.54 MB | **499 %** |
| WireGuard-ESP32, for scale | 0.02 MB | 1.8 % |

**Findings for the report:**

* **strongSwan cannot be put on the ESP32.** It depends on OS features the ESP32 doesn't have, and even the code alone (1.5 MB without OpenSSL, 6.5 MB with it) is larger than the ESP32's whole program space.
* **Its RAM need is far above the ESP32's.** charon's private memory is about 2,600 KB, 15× the ESP32's free heap (180 KB), and ML-KEM adds at most ~43 KB to it. The cost is the daemon itself, not the post-quantum maths.
* **IKEv2 is a heavy handshake even when classical.** 4 messages and 1,772 B, 6× WireGuard. Adding ML-KEM-768 as a hybrid adds 2 messages (IKE_INTERMEDIATE) and brings it to 4,262 B, 14× WireGuard.
* **ML-KEM-768 alone puts 1,412 B in the first packet**, close to the 1,500 B MTU. Larger KEMs or certificates would need fragmentation, which is extra work and memory a small device would have to handle.
* **strongSwan's post-quantum support covers the key exchange only.** strongSwan 6.1.0 has no ML-DSA (or other post-quantum signature): `pki --gen --type` offers only rsa, ecdsa, ed25519 and ed448, and loading an ML-DSA key fails. So authentication stays classical (Ed25519 here), and a quantum attacker who can forge signatures could still impersonate a peer. A fully post-quantum mode equivalent to our VPN's ML-KEM + ML-DSA design is **not available** in strongSwan 6.1.0.
* **The data channel itself is cheap**: ESP adds 56 B per packet and ~0.05 ms round trip on the PC. As with WireGuard, the problem for constrained devices is the control plane (daemon, handshake, PKI), not packet encryption.

**Caveats.** Times are between two containers on one x86 PC (no Wi-Fi, fast CPU), so they say nothing about ESP32 speed; only bytes, message counts, RAM and code size carry over. strongSwan sizes are x86-64 binaries (Xtensa code would be somewhat different in size, but not by 4–5×). Run 3 of the three ML-KEM modes was taken after Docker Desktop restarted and its handshake times are lower (≈4 ms vs ≈7 ms), which is why their time CIs are wide; bytes and memory are identical across runs.

### How the work differed from the plan

* **No ML-DSA mode.** The plan included a full post-quantum mode (ML-KEM + ML-DSA certificates). strongSwan 6.1.0 doesn't support ML-DSA, so we ran ML-KEM-768 alone instead and recorded the missing ML-DSA as a finding.
* **First full run discarded.** The first full run sent the ping test unencrypted: strongSwan's `bypass-lan` plugin exempts the local subnet (both containers are in 172.30.0.0/24) from IPsec. The plugin is now disabled in `start_charon.sh`; each pcap now holds 400 ESP packets for the 200 pings, which confirms the traffic was encrypted.
* **The run was resumed.** The session ended after 9 of 12 runs (Docker Desktop stopped). The last 3 runs were taken with `--first-run 3`, and the console log has both parts.
* **The ESP32 compile attempt was done later, on 6 Dec 2026, after the source download was allowed.** Pass 2 (empty header stubs) and pass 3 (`err_t` rename) were added once pass 1 showed that the first missing header stops every file before any other problem is visible.

## Step-by-step: run strongSwan and talk through the VPN

You need **Docker Desktop** running on Windows. Open **Git Bash** (or PowerShell) in `Benchmarking/7_strongswan`.

**Quick version (everything automatic):**

```bash
python run_benchmark.py                 # builds, starts, runs 4 modes x 3 runs x 100 handshakes (~13 min)
python analyze_ike_pcap.py results/*/*_run?.pcap
python compare_strongswan.py            # results/comparison.md + kpi_summary.csv
python make_graphs.py                   # results/graphs/*.png
python run_benchmark.py --down          # remove the containers and network when done
```

**By hand, to see each step** (what `run_benchmark.py` does for you). In Git Bash put `MSYS_NO_PATHCONV=1` in front of `docker exec` commands so paths like `/etc/...` are not changed into Windows paths.

1. **Build the image.**
   `docker build -t pqc-bench/strongswan:6 -f docker/Dockerfile .`
   *Downloads Alpine Linux with strongSwan 6.1.0, OpenSSL, tcpdump and Python into one image. Both VPN ends use the same image.*

2. **Make a private network.**
   `docker network create --subnet 172.30.0.0/24 pqc-sswan-net`
   *A virtual LAN inside Docker, like plugging two machines into one switch.*

3. **Start the two VPN ends.**
   ```bash
   docker run -d --name pqc-sswan-gw --network pqc-sswan-net --ip 172.30.0.10 --cap-add NET_ADMIN --cap-add NET_RAW pqc-bench/strongswan:6
   docker run -d --name pqc-sswan-cl --network pqc-sswan-net --ip 172.30.0.20 --cap-add NET_ADMIN --cap-add NET_RAW pqc-bench/strongswan:6
   ```
   *`gw` is the VPN gateway (the "server"), `cl` is the client. Each runs `charon`, the strongSwan daemon. `NET_ADMIN` lets charon install encryption rules in the Linux kernel; `NET_RAW` allows ping.*

4. **Check that charon is alive.**
   `docker exec pqc-sswan-cl swanctl --stats`
   *`swanctl` is the remote control for charon. This shows uptime and loaded plugins.*

5. **Make the certificates (the "ID cards").**
   `docker exec pqc-sswan-gw /bench/gen_certs.sh /certs`
   *Creates a small certificate authority (CA) and one Ed25519 certificate each for the gateway and the client. Each side proves who it is with its certificate and private key.*
   Copy the client's files across (via your PC):
   ```bash
   for f in caCert.pem clCert.pem clKey.pem gwCert.pem; do docker cp pqc-sswan-gw:/certs/$f .; docker cp $f pqc-sswan-cl:/etc/swanctl/; done
   ```
   Then put each file in the folder charon reads. The CA goes in `x509ca/`, the side's own certificate in `x509/`, its key in `private/`:
   ```bash
   docker exec pqc-sswan-gw sh -c 'cp /certs/caCert.pem /etc/swanctl/x509ca/; cp /certs/gwCert.pem /etc/swanctl/x509/; cp /certs/gwKey.pem /etc/swanctl/private/'
   docker exec pqc-sswan-cl sh -c 'cd /etc/swanctl; mv caCert.pem x509ca/; mv clCert.pem x509/; mv clKey.pem private/; rm gwCert.pem'
   ```
   Delete the copies on your PC afterwards (`rm caCert.pem clCert.pem clKey.pem gwCert.pem`); never commit private keys.

6. **Write the VPN settings.** In each container, create `/etc/swanctl/conf.d/bench.conf`. The function `conf()` in `run_benchmark.py` prints the exact text. The important lines:
   * `proposals = aes256gcm16-prfsha256-x25519-ke1_mlkem768`: *which crypto to use. `x25519` is the classical key exchange; `ke1_mlkem768` adds post-quantum ML-KEM-768 as a second key exchange (hybrid). Use `...-x25519` for classical, or `...-mlkem768` for ML-KEM only.*
   * `local_ts` / `remote_ts`: *which traffic goes into the tunnel (here: between 172.30.0.20 and 172.30.0.10).*
   * `esp_proposals = aes256gcm16`: *how the data packets are encrypted (ESP, AES-GCM).*

   Then load it on both sides: `docker exec pqc-sswan-gw swanctl --load-all` (and the same for `pqc-sswan-cl`).
   *charon reads the settings, certificates and keys.*

7. **Ping without the VPN first.**
   `docker exec pqc-sswan-cl ping -c 5 172.30.0.10`
   *Plain, unencrypted traffic: the baseline.*

8. **Bring the tunnel up.**
   `docker exec pqc-sswan-cl swanctl --initiate --child net`
   *The client starts the IKEv2 handshake: IKE_SA_INIT (key exchange), IKE_INTERMEDIATE (the extra ML-KEM exchange, hybrid only), IKE_AUTH (certificates and signatures). You should see `IKE_SA gw[1] established`, `CHILD_SA net{1} established` and `initiate completed successfully`.*

9. **Check the tunnel.**
   `docker exec pqc-sswan-cl swanctl --list-sas`
   *Shows the live security associations: the chosen algorithms (e.g. `CURVE_25519/KE1_ML_KEM_768`) and the byte counters.*

10. **Talk through the VPN.**
    `docker exec pqc-sswan-cl ping -c 5 172.30.0.10`
    *Same command as step 7, but now the kernel encrypts every packet with ESP. Run `swanctl --list-sas` again: the byte counters have gone up. To see it on the wire, run `docker exec pqc-sswan-cl tcpdump -n -i eth0 esp` in a second terminal while you ping. It shows `ESP(spi=...)` packets instead of ICMP.*

11. **Close the tunnel.**
    `docker exec pqc-sswan-cl swanctl --terminate --ike gw`
    *Sends a DELETE message and removes the keys; traffic is plain again.*

12. **Clean up.**
    `python run_benchmark.py --down`
    *Removes both containers and the network. The image stays, so the next start is fast.*

## Demo for screenshots: watch what happens in the background

Use **PowerShell** (no path problems, unlike Git Bash) in `Benchmarking/7_strongswan`, with Docker Desktop running. This doesn't touch `results/`.

1. `python run_benchmark.py --set-mode hybrid_mlkem768` starts both ends (if needed) and loads one mode. The others are `classical`, `hybrid_mlkem512` and `pq_mlkem768`.
2. **Terminal A, the gateway's daemon log:** `docker exec -it pqc-sswan-gw tail -f /var/log/charon.log`. You see the gateway receive each IKE message, check the client's certificate and install the keys.
3. **Terminal B, the wire:** `docker exec -it pqc-sswan-cl tcpdump -n -i eth0 "udp port 500 or esp"`. You see the 6 IKE packets: `ikev2_init`, `#43` (IKE_INTERMEDIATE with ML-KEM; tcpdump has no name for it), `ikev2_auth`. Then `ESP(spi=...)` packets instead of readable pings, and `inf2` (DELETE) at the end.
4. **Terminal C, the commands:**
   * `docker exec pqc-sswan-cl ping -c 3 172.30.0.10`: plain ping, so terminal B shows nothing (no ESP yet).
   * `docker exec pqc-sswan-cl swanctl --initiate --child net`: the handshake, printed step by step.
   * `docker exec pqc-sswan-cl swanctl --list-sas`: the tunnel and its algorithms (`CURVE_25519/KE1_ML_KEM_768`).
   * `docker exec pqc-sswan-cl ping -c 3 172.30.0.10`: terminal B now shows ESP packets.
   * `docker exec pqc-sswan-cl ip xfrm state`: the keys charon handed to the Linux kernel. This is the part the ESP32 doesn't have. It prints the live session keys; they are throw-away lab keys and are deleted at terminate.
   * `docker exec pqc-sswan-cl swanctl --terminate --ike gw`: closes the tunnel.
5. Stop terminals A and B with `Ctrl+C`. When finished, run `python run_benchmark.py --down`.

## Files

| File | What it does |
|---|---|
| `docker/Dockerfile` | Alpine edge + strongSwan 6.1.0 + OpenSSL 3.5 + tcpdump + Python |
| `container_scripts/start_charon.sh` | Starts charon with file logging; disables `bypass-lan` |
| `container_scripts/gen_certs.sh` | Ed25519 CA + gateway + client certificates with `pki` |
| `container_scripts/bench_loop.py` | Inside the client: 100 × (initiate → ping → terminate), prints `BENCH`/`CYCLE` lines |
| `run_benchmark.py` | Host orchestrator: containers, certs, per-mode config, tcpdump, logs, memory, footprint |
| `analyze_ike_pcap.py` | IKEv2 metrics from the pcaps (per exchange bytes/timing, fragments, ESP) |
| `compare_strongswan.py` | `results/comparison.md` and `results/kpi_summary.csv` (with ESP32 / WireGuard) |
| `make_graphs.py` | `results/graphs/fig1`–`fig5` |
| `results/<mode>/` | Per run: `.log`, `.csv`, `_cycles.csv`, `_memory.csv`, `.pcap`, `_pcap.csv`, `_handshakes.csv`, charon logs |
| `results/footprint.csv` | Bytes on disk of charon, libraries, plugins, OpenSSL |
| `esp32_compile_attempt/compile_on_esp32.py` | Compiles 20 strongSwan 6.1.0 files with the ESP32 compiler (3 passes) |
| `esp32_compile_attempt/summary.md`, `results.csv`, `results_pass2_stubbed_headers.csv`, `logs/` | What failed and why, per file and pass |
