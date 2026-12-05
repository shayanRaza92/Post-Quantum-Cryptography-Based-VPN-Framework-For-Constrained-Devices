# WireGuard on the ESP32: results

WireGuard runs: 3, handshake captures: 2, no-WireGuard builds: 1, our-VPN runs: 3, TLS runs: 1.
Values are the mean over runs ± 95% confidence interval (no ± when there is one run).

## 1. With vs without WireGuard (same ESP32, same Wi-Fi, same run, measured alternately)

| KPI | No VPN | WireGuard | Difference |
|---|---:|---:|---:|
| UDP round trip, 64B (median) | 7.01 ± 4.22 ms | 7.14 ± 3.74 ms | 0.12 ± 0.92 ms |
| UDP round trip, 1023B (median) | 10.36 ± 6.88 ms | 11.44 ± 5.23 ms | 1.08 ± 1.70 ms |
| TCP round trip, 64B (median) | 6.86 ± 3.32 ms | 7.73 ± 4.39 ms | 0.87 ± 1.07 ms |
| TCP round trip, 1023B (median) | 10.74 ± 5.37 ms | 12.72 ± 6.15 ms | 1.98 ± 1.24 ms |
| TCP upload speed (median of reps) | 1,394.1 ± 2,923.3 kbps | 1,119.3 ± 2,443.1 kbps | +12.8 ± 239.5 % |
| UDP send rate the ESP32 reached | 4,132.0 ± 12,792.7 kbps | 2,008.5 ± 6,692.2 kbps | -49.7 ± 76.6 % |
| UDP rate that arrived | 4,124.4 ± 12,810.7 kbps | 2,007.5 ± 6,694.5 kbps | -49.0 ± 79.6 % |
| UDP packet loss | 0.4 ± 1.7 % | 1.0 ± 2.2 % | +0.57 ± 2.44 points |

Difference column: worked out within each run (WireGuard and no VPN measured side by side), then averaged over the runs. The absolute speeds vary a lot between runs because the Wi-Fi hotspot's speed changed; the paired difference is the fair measure of WireGuard's effect.

Per-packet size cost of WireGuard (protocol arithmetic): the whole inner IP packet is padded to a multiple of 16 B, gets 32 B (16 B header + 16 B tag), and goes inside a new IPv4 + UDP header (28 B).
* 64 B UDP message: 92 B as an IP packet without the VPN, 156 B with WireGuard (+64 B, +70 %).
* 1023 B UDP message: 1,051 B as an IP packet without the VPN, 1,116 B with WireGuard (+65 B, +6 %).

## 2. Setting up a tunnel on the ESP32

| KPI | Value |
|---|---:|
| Wi-Fi join (before anything) | 1,612 ± 2,897 ms |
| Getting the real time by NTP (WireGuard needs it) | 1,833 ± 4,558 ms |
| Tunnel up: wg.begin() to first packet back, median | 585.3 ± 63.9 ms |
| Tunnel up, p95 | 652.7 ± 256.5 ms |
| Time inside wg.begin() | 61.06 ± 0.00 ms |
| Failed tunnel set-ups (of 100) | 0.0 ± 0.0 |
| Handshake on the wire (pcap), median | 69.7 ± 13.4 ms |
|   of which the laptop's work (pcap) | 1.52 ± 0.20 ms |
|   of which Wi-Fi + the ESP32's work on the reply (pcap) | 68.3 ± 13.5 ms |
| Handshake bytes, UDP payload (pcap) | 240 ± 0 B |
| Repeated initiations (no handshake completed) | 10 ± 57 |
| X25519 key pair (WireGuard library code) | 29.83 ± 0.00 ms |
| X25519 Diffie-Hellman (WireGuard library code) | 29.86 ± 0.00 ms |
| ChaCha20-Poly1305 encrypt, 64 B | 0.046 ± 0.000 ms |
| ChaCha20-Poly1305 encrypt, 1023 B | 0.344 ± 0.000 ms |
| Tunnel up with the clock set to 1970 (1 = yes) | 0 ± 0 |
| Tunnel up after the clock was fixed (1 = yes) | 1 ± 0 |

The ESP32's handshake work is about 4 to 5 X25519 operations (1 key pair, 2 DH for message 1, 2 DH to read the reply): about 119 to 149 ms with the library's X25519. If tunnel-up times are much longer than the on-wire handshake and spread over a few hundred ms, that is the library's periodic timer starting the handshake, not the crypto.

## 3. Memory and flash

| KPI | Value |
|---|---:|
| Heap in total | 293,800 ± 143 B |
| Heap free before WireGuard starts | 184,752 ± 0 B |
| Heap used by one tunnel (median) | 1,237 ± 11 B |
| Heap lost per reconnect (wg.end() not giving memory back) | 1 ± 1 B |
| Heap peak used, whole program | 168,084 ± 338 B |
| Largest free heap block at the end | 110,580 ± 0 B |
| Firmware size, with WireGuard | 786,272 ± 0 B |
| Firmware size, same sketch without WireGuard | 762,048 B |
| Heap peak used, same sketch without WireGuard | 169,344 B |
| **Flash cost of the WireGuard library** | **24,224 B** |

## 4. WireGuard next to our VPN and mutual TLS 1.3 (all classical, same ESP32)

| KPI | WireGuard | Our VPN | Mutual TLS 1.3 |
|---|---:|---:|---:|
| Handshake bytes (protocol payload) | 240 ± 0 B | 346 ± 0 B | 1,383 B |
| Handshake time on the ESP32, median (see note) | 585.3 ± 63.9 ms | 85.7 ± 4.2 ms | 158.0 ms |
| WireGuard handshake on the wire, median (pcap; without making message 1) | 69.7 ± 13.4 ms | n/a | n/a |
| Added delay, 64 B (median) | 0.87 ± 1.07 ms | 0.26 ± 0.80 ms | 0.94 ms |
| Added delay, 1023 B (median) | 1.98 ± 1.24 ms | 0.69 ± 4.95 ms | 6.11 ms |
| Heap peak used, whole program | 168,084 ± 338 B | 129,788 ± 9,244 B | 188,020 B |
| Firmware size | 786,272 ± 0 B | 1,045,904 ± 0 B | 1,143,680 B |
| Post-quantum | No (X25519 only) | Yes, in PQC_VPN (ML-KEM-512 + ML-DSA-44) | Yes, with PQC groups and certificates |
| Authenticates the device (signature) | No: static X25519 keys, no signatures | Yes (Ed25519 / ML-DSA-44) | Yes (certificates) |

Notes: WireGuard's handshake bytes are UDP payload; the VPN's and TLS's are TCP payload, and they also need a TCP connection first (WireGuard does not). WireGuard's ESP32-side time is wg.begin() to the first packet back, so it includes the library's start-up and timer and one data round trip; the pcap row is the handshake alone but starts after the ESP32 has made message 1 (about 3 X25519, see section 2). Our VPN's and TLS's times start when the client starts its key exchange. WireGuard's added delay here is the TCP one, like the other two. Heap peak is the whole program's, and in this test it is set by the UDP throughput test's send buffers (the build without WireGuard reaches the same peak). **The WireGuard firmware is built on Arduino core 2.0.17, the others on 3.3.12**, so firmware size and heap are only roughly comparable; the like-for-like WireGuard cost is in section 3.

## 5. Why the existing VPNs do not fit a post-quantum constrained device

Measured ESP32 limits (this run) against what each option would need (published sizes).

| Requirement | Needs | ESP32 / protocol limit | Fits? |
|---|---:|---:|---|
| WireGuard handshake message 1 in one UDP packet (classical) | 148 B | 1,420 B (MTU) | yes |
| Post-quantum WireGuard message: ML-KEM-512 public key + ciphertext | 1,568 B | 1,420 B (MTU) | **no** (1.1x too big) |
| Post-quantum WireGuard message: one ML-DSA-44 signature | 2,420 B | 1,420 B (MTU) | **no** (1.7x too big) |
| Rosenpass (post-quantum add-on for WireGuard): the peer's Classic McEliece-460896 public key | 524,160 B | 184,752 B (free heap) | **no** (2.8x too big) |
| Same key against the ESP32's whole heap | 524,160 B | 293,800 B (heap total) | **no** (1.8x too big) |
| Same key against the largest single free block | 524,160 B | 110,580 B (largest block) | **no** (4.7x too big) |
| TLS-based VPN control channel (e.g. OpenVPN): whole-program heap peak of mutual TLS 1.3 measured in test 5, before any VPN data channel | 188,020 B | 293,800 B (heap total) | yes |

Things that cannot be shown as one number, but that the runs above give evidence for:
* **No post-quantum security.** WireGuard's key exchange is X25519 only (section 2, T1).
* **Needs the real time.** Every handshake carries a timestamp (T0 NTP cost, T5 result).
* **No device authentication beyond a static key**, and every peer must be configured by hand on the server (AllowedIPs); there is no signature or certificate to revoke.
* **Library maintenance.** The common ESP32 WireGuard library does not build on the current Arduino core (3.x); the test had to use core 2.0.17.
* **OpenVPN and IPsec/IKEv2** were not run on the ESP32: neither ships in ESP-IDF or the Arduino core. The TLS row above is a lower bound for OpenVPN's control channel only: it shows memory is not what stops a TLS-based VPN on this board (test 5 ran TLS on it); the missing implementation is.

