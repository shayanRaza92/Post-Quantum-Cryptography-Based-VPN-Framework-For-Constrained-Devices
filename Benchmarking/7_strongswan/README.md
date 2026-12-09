# 7. strongSwan (IKEv2/IPsec) in Docker, and why it cannot run on the ESP32

strongSwan is the main open-source IPsec VPN, and version 6 **does** offer post-quantum key exchange (ML-KEM). This test asks two questions:

1. **Can strongSwan run on the ESP32?** No. It does not reach the board at all (see below).
2. **What would it cost?** We run it in its normal home (Linux, here in two Docker containers) and measure handshake bytes, messages, time, RAM and code size for four key-exchange modes. We then set those numbers against the ESP32's limits and against our VPN, which runs on the same ESP32 (test 4).

strongSwan is **not compared with the other existing VPNs** (WireGuard, OpenVPN). The point of this test is to show, factor by factor, why strongSwan does not fit a constrained device, and what our VPN does instead. All ESP32 figures come from one place, [`../tools/our_vpn_reference.py`](../tools/our_vpn_reference.py): the heap and our VPN's handshake and memory were measured on the ESP32 in test 4, and the firmware sizes of both our builds were compiled with arduino-esp32 3.3.12.

## What happens if you try strongSwan on the ESP32

You never get as far as an error *on the board*. The ESP32 doesn't stall, quit or print anything, because **no firmware can be built**. strongSwan is written for a full operating system (Linux, BSD, macOS, Windows), and the ESP32 runs a small real-time OS (FreeRTOS/ESP-IDF) that lacks what strongSwan needs:

| strongSwan needs | ESP32 (ESP-IDF) has | Our VPN uses instead |
|---|---|---|
| The kernel's IPsec engine (Linux XFRM through netlink) to encrypt packets | no IPsec engine, no netlink | its own encryption inside the program |
| Plugins loaded from files at start-up (`dlopen`) | no dynamic loading, no file system for code | one statically linked firmware |
| Config files, a control socket (`swanctl` talks to `charon` over a Unix socket) | no Unix sockets, no processes | settings compiled in (`config.h`) |
| OpenSSL 3.5 for ML-KEM (5 MB of code) | 1.31 MB for the *whole* program | mlkem-native + mldsa-native; whole firmware 1.06 MB |
| About 2,650 KB of private RAM (measured below) | 277 KB of heap in total | whole program peak 127 KB |

So the honest answer is that it fails **at build time**. A port would mean rewriting the IPsec data path, the plugin system and the control interface, which amounts to writing a different VPN.

### We tried: real strongSwan 6.1.0 source through the ESP32 compiler

[`esp32_compile_attempt/`](esp32_compile_attempt/) compiles 20 key strongSwan source files, one at a time, with **the ESP32 compiler the Arduino IDE installs today** (arduino-esp32 core 3.3.12, ESP-IDF 5.5.5, `xtensa-esp-elf-gcc` 14.2.0) and the exact flag files the Arduino build passes to gcc. That is the same core our VPN is built with. The files cover the IKE engine, the plugins needed to run at all, ML-KEM, and `charon`'s `main()`. Full table: [`esp32_compile_attempt/summary.md`](esp32_compile_attempt/summary.md). Every compiler message is in [`logs/`](esp32_compile_attempt/logs/).

| Pass | What we did | Files compiled |
|---|---|---:|
| 1 | The source as it is | **0 of 20** |
| 2 | Each missing header replaced by an empty file (19 headers needed this) | **0 of 20** |
| 3 | As pass 2, plus strongSwan's `err_t` type renamed | 11 of 20 |

* **Pass 1: nothing compiles.** Every file stops at the first `#include` the ESP32 SDK doesn't have: `poll.h` (15 files), `sys/utsname.h` (3), `sys/mman.h` (1), `syslog.h` (1). These come in through strongSwan's common header (`utils.h`), so even a plain linked list can't be built.
* **Pass 2: 19 headers are missing in total.** Among them: `dlfcn.h` (plugin loading), `linux/xfrm.h`, `linux/netlink.h`, `linux/rtnetlink.h` and `linux/ipsec.h` (the Linux kernel's IPsec and routing interfaces), `syslog.h`, `sys/mman.h`, `sys/prctl.h`, and `openssl/evp.h`. With empty stand-ins, all 20 files still fail. The compiler reports **32 missing functions and macros** (e.g. `dlopen`, `mmap`, `openlog`, `prctl`, `uname`, `gettid`, `NLMSG_DATA`) and **150 missing constants and types** (e.g. `XFRM_MSG_NEWSA`, `NLM_F_REQUEST`, `IPPROTO_ESP`, `IPV6_PKTINFO`, `LOG_DAEMON`).
* **A name clash in every file:** strongSwan's `err_t` (an error string) and the ESP32 network stack's `err_t` (lwIP's error code) are different types with the same name. Pass 3 renames strongSwan's to see what's left.
* **Pass 3: the IKE logic is portable C, the parts that touch the OS are not.** The 11 files that compile include the list, proposal parser, IP address, lock, scheduler, IKE_SA_INIT and receiver code. Caveats:
  * The `openssl_kem.c` (ML-KEM) result is empty: without OpenSSL, all of its ML-KEM code is removed by `#if`. ESP-IDF ships mbedTLS, which has no ML-KEM.
  * The Unix-socket files (`stream_unix.c`, `vici_socket.c`) compile, but the ESP32's network stack has no Unix sockets, so `swanctl` could never talk to `charon`.
* **The 9 files that still fail are the ones that make strongSwan a VPN on an OS:**
  * the kernel IPsec/XFRM plugin (`kernel_netlink_ipsec.c`): **400+ errors**, the compiler stopped at its 400 limit;
  * routes and addresses over netlink (`kernel_netlink_net.c`): 313 errors;
  * the IKE UDP socket (`socket_default_socket.c`): IPv6 packet info is missing;
  * plugin loading (`dlopen`), file mapping (`mmap`), syslog, Linux capabilities (`prctl`), threads (`gettid`), and `charon.c` itself.

**Conclusion.** The ESP32 never gets a firmware image, so there is nothing to flash and nothing to run. Even after stubbing headers and fixing the name clash, the encryption of the actual packets fails, because it is done by the Linux kernel (XFRM), which the ESP32 doesn't have. That would have to be rewritten, together with the plugin loader, the control socket and the ML-KEM backend.

No Arduino sketch (`.ino`) is involved: strongSwan is a C program, so its `.c` files go straight to the ESP32 compiler. The 20 tested files are kept, unmodified and with strongSwan's GPL license, in [`esp32_compile_attempt/strongswan_tested_files/`](esp32_compile_attempt/strongswan_tested_files/). They need the rest of the strongSwan tree to compile, so that tree is downloaded rather than stored in the repo.

To repeat it (Git Bash, Docker running), in `esp32_compile_attempt/`:

```bash
bash get_strongswan_source.sh                 # downloads 6.1.0, checks MD5 + SHA-256, runs ./configure in a container
python compile_on_esp32.py ./strongswan-6.1.0  # the 3 passes; rewrites summary.md, results*.csv, logs/
```

The downloaded tree is about 55 MB and is gitignored. The script finds the newest arduino-esp32 3.x core the Arduino IDE installed (`%LOCALAPPDATA%\Arduino15\packages\esp32`; `--pkg` and `--core-version` to choose another) and reads the compiler and its flag files from it. One adjustment is made: `HAVE_INT128` is undone, because `config.h` came from 64-bit Linux and the ESP32 is 32-bit.

(The older arduino-esp32 core 2.0.17 is installed on this PC only because the WireGuard-ESP32 library of test 6 does not build on core 3.x. It is not used here.)

### In the Arduino IDE

It can't be built there either. [`esp32_compile_attempt/arduino_ide_attempt/`](esp32_compile_attempt/arduino_ide_attempt/README.md) is a sketch with strongSwan's core library (139 `.c` files) in its `src/` folder.
* **Plain Verify fails:** strongSwan stops itself with `#error config.h not included`, because the IDE can't pass `-include config.h`, and then `poll.h` is missing.
* **Verify with that option added fails too:** adding it the way a `platform.local.txt` edit would gets one step further, then stops at the same missing `poll.h`. The IDE uses the same compiler, so it hits the same wall.

### Running the ESP32 compiler yourself (PowerShell or cmd)

The compiler is a normal Windows program inside the Arduino folder. One file by hand, from the `strongswan-6.1.0` folder made by `get_strongswan_source.sh`:

```powershell
$L   = "$env:LOCALAPPDATA\Arduino15\packages\esp32\tools\esp32-libs\3.3.12"          # ESP-IDF headers + flag files
$GCC = "$env:LOCALAPPDATA\Arduino15\packages\esp32\tools\esp-x32\2601\bin\xtensa-esp32-elf-gcc.exe"
& $GCC "@$L\flags\defines" -iprefix "$L\include\" "@$L\flags\includes" "-I$L\qio_qspi\include" "@$L\flags\c_flags" `
   -I. -Isrc\libstrongswan -Isrc\libcharon -include config.h -Os -c src\charon\charon.c -o NUL
```

In **cmd**, the same command on one line, with `%LOCALAPPDATA%` in place of `$env:LOCALAPPDATA` and `^` for line breaks. The `@file` arguments are the flag files the Arduino build uses. The output is gcc's error messages, e.g. `fatal error: sys/utsname.h: No such file or directory`. Windows PowerShell 5.1 shows them in red with a `NativeCommandError` wrapper; that is normal. To save them, add `2> charon_errors.txt` at the end (in cmd too). (The command leaves out the `HAVE_INT128` fix the script applies, so a file that gets past its headers may also report an `__int128` error.)

To run all 20 files and get the tables, use the scripts. `compile_on_esp32.py` writes `summary.md` (readable tables), `results.csv` (pass 1, per file), `results_pass2_stubbed_headers.csv` (passes 2 and 3) and `logs/` (full compiler output per file and pass):

```powershell
cd Benchmarking\7_strongswan\esp32_compile_attempt
bash get_strongswan_source.sh                                  # once (Git Bash or WSL bash; needs Docker)
python compile_on_esp32.py .\strongswan-6.1.0                  # ESP32 compiler (core 3.3.12) -> this folder
python arduino_ide_attempt\prepare_sketch.py .\strongswan-6.1.0 --compile   # Arduino IDE build -> arduino_ide_attempt\
```

## Results (6 Dec 2026)

strongSwan **6.1.0** (Alpine edge, OpenSSL 3.5), two containers on one Windows PC. 4 modes × 3 runs × 100 handshakes = **1,200 handshakes, 0 failed**. Full tables: [`results/comparison.md`](results/comparison.md). Graphs: [`results/graphs/`](results/graphs/). Values are the mean over 3 runs. Our VPN's columns: classical measured on the ESP32 (test 4); post-quantum from its protocol message sizes ([`PQC_VPN/README.md`](../../PQC_VPN/README.md)).

| | X25519 (classical) | X25519 + ML-KEM-512 | X25519 + ML-KEM-768 | ML-KEM-768 only | Our VPN, classical | Our VPN, post-quantum |
|---|---:|---:|---:|---:|---:|---:|
| Handshake messages | 4 | 6 | 6 | 4 | 4 | 4 |
| Handshake bytes (all IP packets, same PC) | 1,772 | 3,558 | 4,262 | 3,980 | 830 (346 B of it payload) | 7,358 (6,562 B of it payload) |
| IP packets per handshake | 4 | 6 | 6 | 4 | 9 (incl. TCP SYN and ACKs) | 15 (incl. TCP SYN and ACKs) |
| Largest IP packet | 644 | 893 | 1,277 | **1,412** (MTU 1,500) | 180 | 1,500 (TCP splits the 3,220 B message; no IP fragments) |
| Handshake time on the same PC (median) | 4.8 ms | 6.0 ms | 6.3 ms | 4.3 ms | **3.2 ms** | **5.1 ms** |
| Failed handshakes | 0/300 | 0/300 | 0/300 | 0/300 | 0 (test 4) | |
| Post-quantum key exchange | no | yes | yes | yes | no | yes (ML-KEM-512) |
| Post-quantum authentication | no | **no** | **no** | **no** | no | **yes (ML-DSA-44)** |

| Resource | strongSwan | ESP32 limit | Our VPN on the ESP32 |
|---|---:|---:|---:|
| charon private RAM (heap + stacks) after 100 handshakes | **2,603–2,645 KB** (all modes) | 277 KB heap in total → **9.6× too much** | whole program peak 127 KB (46 % of the heap) |
| charon resident RAM (incl. shared libraries) | 9,600–9,728 KB | **35×** | |
| Code: charon + its 2 libraries | 1.01 MB | 1.31 MB app partition (77 % used before plugins) | |
| + the 11 plugins this test needs | 1.54 MB | **117 %**: already does not fit | |
| + OpenSSL libcrypto (needed for ML-KEM) | 6.54 MB | **499 %** | whole firmware 1.05 MB classical, 1.06 MB post-quantum (80–81 %) |

**Findings for the report:**

* **strongSwan cannot be put on the ESP32.** It depends on OS features the ESP32 doesn't have (0 of 20 core files compile), and even the code alone (1.5 MB without OpenSSL, 6.5 MB with it) is larger than the ESP32's whole program space. Our VPN's whole firmware, post-quantum included, is 1.06 MB.
* **Its RAM need is far above the ESP32's.** charon's private memory is about 2,650 KB, 9.6× the ESP32's whole heap (277 KB), and ML-KEM adds at most ~43 KB to it. The cost is the daemon itself, not the post-quantum maths. Our VPN's whole program peaks at 127 KB on the same ESP32.
* **IKEv2 is a heavy handshake even when classical.** 4 messages and 1,772 B, 2.1× our classical VPN's 830 B (all IP packets, TCP set-up included; 346 B of payload). Adding ML-KEM-768 as a hybrid adds 2 messages (IKE_INTERMEDIATE) and brings it to 4,262 B.
* **ML-KEM-768 alone puts 1,412 B in the first packet**, close to the 1,500 B MTU. Larger KEMs or certificates would need fragmentation, which is extra work and memory a small device would have to handle.
* **strongSwan's post-quantum support covers the key exchange only.** strongSwan 6.1.0 has no ML-DSA (or other post-quantum signature): `pki --gen --type` offers only rsa, ecdsa, ed25519 and ed448, and loading an ML-DSA key fails. So authentication stays classical (Ed25519 here), and a quantum attacker who can forge signatures could still impersonate a peer. Our VPN's post-quantum handshake (7,358 B on the link) is larger than strongSwan's ML-KEM modes precisely because it carries two ML-DSA-44 signatures (2,420 B each), which strongSwan cannot send at all.
* **On the same PC, our post-quantum handshake (5.1 ms, ML-KEM-512 + ML-DSA-44 both ways) is as fast as strongSwan's ML-KEM modes (4.3–6.3 ms), which authenticate with classical Ed25519 only**; our classical handshake is 3.2 ms vs 4.8 ms.
* **The data channel itself is cheap**: ESP adds 56 B per packet and ~0.05 ms round trip on the PC. The problem for constrained devices is the control plane (daemon, handshake, PKI), not packet encryption.

**Why handshake time is compared on the PC, not on the ESP32.** strongSwan cannot run on the ESP32, so its only possible timing is on a PC. Our VPN's ESP32 times (test 4) come from a 240 MHz microcontroller over Wi-Fi, so putting them next to strongSwan's would compare two computers, not two protocols. Instead our VPN was timed the same way as strongSwan: the real gateway code and a simulated ESP32 that speaks the ESP32's exact protocol, in Linux (WSL2 Ubuntu) on the same PC, 3 runs × 100 handshakes per build ([`../tools/run_our_vpn_pc_handshake.sh`](../tools/run_our_vpn_pc_handshake.sh), results in `../tools/our_vpn_pc_handshake.csv`; its packets were captured with tcpdump on the loopback with MTU 1,500 and segmentation offloads off, so they are counted like real link packets: `../tools/our_vpn_pc_wire.csv`). The measure favours strongSwan: its time is from the first to the last handshake packet (pcap), while ours starts at the client's TCP connect (TCP set-up and the client's first key generation included) and ends at the check of the final tag; and our gateway is Python (crypto in C) while strongSwan is C.

**Caveats.** All times here are on an x86 PC (no Wi-Fi, fast CPU), so they say nothing about ESP32 speed. Both handshakes' bytes are whole IP packets; ours include the TCP connection set-up, which IKEv2 (UDP) does not need. strongSwan sizes are x86-64 binaries (Xtensa code would be somewhat different in size, but not by 4–5×). Our post-quantum VPN has not yet been measured on the ESP32 over Wi-Fi, so its heap is not shown; its firmware size and message sizes are. Run 3 of the three ML-KEM modes was taken after Docker Desktop restarted and its handshake times are lower (≈4 ms vs ≈7 ms), which is why their time CIs are wide; bytes and memory are identical across runs.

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
| `compare_strongswan.py` | `results/comparison.md` and `results/kpi_summary.csv` (against the ESP32's limits and our VPN) |
| `make_graphs.py` | `results/graphs/fig1`–`fig5` |
| `results/<mode>/` | Per run: `.log`, `.csv`, `_cycles.csv`, `_memory.csv`, `.pcap`, `_pcap.csv`, `_handshakes.csv`, charon logs |
| `results/footprint.csv` | Bytes on disk of charon, libraries, plugins, OpenSSL |
| `esp32_compile_attempt/compile_on_esp32.py` | Compiles 20 strongSwan 6.1.0 files with the ESP32 compiler (arduino-esp32 3.3.12, 3 passes) |
| `esp32_compile_attempt/arduino_ide_attempt/` | strongSwan's core library as an Arduino sketch; both builds and logs |
| `esp32_compile_attempt/get_strongswan_source.sh` | Downloads (checksum-verified) and configures the strongSwan 6.1.0 tree |
| `esp32_compile_attempt/strongswan_tested_files/` | The 20 tested strongSwan `.c` files, the generated `config.h`, strongSwan's GPL license |
| `esp32_compile_attempt/summary.md`, `results.csv`, `results_pass2_stubbed_headers.csv`, `logs/` | What failed and why, per file and pass |
