# Step 3 (E3): drone authentication on a real Wi-Fi link

Run `link_20261130_225940`. Drone drone-01 at 10.60.60.39, captured on wlo1. 100 authentications per algorithm, style and size. Git commit `f52afccb015c`. Ground station Wi-Fi power saving: off.

Styles: **udp** = one UDP datagram per message (split by the IP layer into 1,500-byte packets); **mav** = MAVLink-sized frames of at most 255 payload bytes, one UDP datagram each (emulated); **tunnel** / **v2ext** = real MAVLink 2 TUNNEL / V2_EXTENSION packets from the official C library, parsed and CRC-checked by pymavlink, one UDP datagram each.

pymavlink 2.4.50: 4900 MAVLink packets parsed, 0 rejected (bad CRC or malformed).


## Largest data that still fitted in ONE packet (measured)

| Algorithm | Wi-Fi UDP: one packet up to | first size that needed 2+ | MAVLink-sized: one frame up to | first size that needed 2+ |
|---|---:|---:|---:|---:|
| Ed25519 | 64 B | - | - | - |
| ECDSA-P256 | 64 B | - | - | - |
| RSA-3072 | 64 B | - | - | - |
| ML-DSA-44 | none | 64 B | - | - |
| ML-DSA-65 | none | 64 B | - | - |
| ML-DSA-87 | none | 64 B | - | - |

'none' = even the smallest message (64 bytes of data) needed more than one packet.

## Wi-Fi UDP: every algorithm and data size (medians)

| Algorithm | Data (B) | Packets | Bytes on wire (auth msg) | Signature share | Challenge to verified (ms) | 95% CI of the median (ms) | p95 (ms) | Drone signing (ms) | Network + ground station (ms) | Transfer of the message (ms) | Lost |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Ed25519 | 64 | 1 | 168 | 38.1% | 20.8 | 20.0-21.8 | 40.5 | 9.9 | 10.9 | 0.00 | 0.0% |
| ECDSA-P256 | 64 | 1 | 175 | 41.1% | 183.7 | 182.8-184.4 | 198.6 | 171.4 | 12.3 | 0.00 | 0.0% |
| RSA-3072 | 64 | 1 | 488 | 78.7% | 395.3 | 394.6-396.8 | 445.9 | 383.3 | 12.2 | 0.00 | 0.0% |
| ML-DSA-44 | 64 | 2 | 2,544 | 95.1% | 69.3 | 60.3-93.6 | 230.0 | 57.0 | 11.0 | 0.00 | 0.0% |
| ML-DSA-65 | 64 | 3 | 3,453 | 95.8% | 118.6 | 95.0-133.9 | 413.9 | 108.1 | 12.6 | 0.00 | 0.0% |
| ML-DSA-87 | 64 | 4 | 4,791 | 96.6% | 162.8 | 147.6-200.3 | 498.3 | 143.7 | 12.5 | 0.00 | 0.0% |

## Real MAVLink 2 V2_EXTENSION packets: every algorithm and data size (medians)

| Algorithm | Data (B) | Packets | Bytes on wire (auth msg) | Signature share | Challenge to verified (ms) | 95% CI of the median (ms) | p95 (ms) | Drone signing (ms) | Network + ground station (ms) | Transfer of the message (ms) | Lost |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Ed25519 | 64 | 1 | 190 | 33.7% | 22.3 | 20.3-28.2 | 124.9 | 9.9 | 12.4 | 0.00 | 0.0% |
| ECDSA-P256 | 64 | 1 | 197 | 36.5% | 182.9 | 181.9-183.8 | 197.8 | 171.4 | 11.5 | 0.00 | 0.0% |
| RSA-3072 | 64 | 2 | 560 | 68.6% | 396.0 | 395.2-396.7 | 441.3 | 383.3 | 12.2 | 0.00 | 0.0% |
| ML-DSA-44 | 64 | 11 | 3,046 | 79.4% | 73.7 | 60.7-87.3 | 175.5 | 52.9 | 15.2 | 5.09 | 0.0% |
| ML-DSA-65 | 64 | 14 | 4,085 | 81.0% | 119.6 | 99.6-155.8 | 331.8 | 90.4 | 18.6 | 6.61 | 0.0% |
| ML-DSA-87 | 64 | 20 | 5,703 | 81.1% | 161.5 | 125.3-184.6 | 538.7 | 136.1 | 22.8 | 11.34 | 0.0% |

## Calculated: sending the signed message over a 57.6 kbit/s MAVLink telemetry radio

Uses the measured message length and frame count (MAVLink-sized style) and adds MAVLink 2's 12 bytes of header and checksum per frame. No IP/UDP headers on a serial radio. A 57,600-baud serial line sends 10 bits per byte (start bit, 8 data bits, stop bit), so time = bytes x 10 / 57,600. Last column: with MAVLink 2's own message signing switched on as well (13 more bytes per frame).

| Algorithm | Data (B) | Frames | Bytes on the radio | Time on the radio (ms) | With MAVLink signing (ms) |
|---|---:|---:|---:|---:|---:|

## Real MAVLink 2 packets on a 57,600-baud telemetry radio (calculated from the MEASURED packet bytes)

Bytes = the MAVLink 2 packets exactly as captured (header, payload after MAVLink 2's trailing-zero truncation, checksum; no IP/UDP). Time = bytes x 10 / 57,600. Last column: MAVLink 2 signing on (13 more bytes per packet).

| Style | Algorithm | Data (B) | Packets | MAVLink bytes | Time on the radio (ms) | With MAVLink signing (ms) |
|---|---|---:|---:|---:|---:|---:|
| v2ext | Ed25519 | 64 | 1 | 162 | 28 | 30 |
| v2ext | ECDSA-P256 | 64 | 1 | 169 | 29 | 32 |
| v2ext | RSA-3072 | 64 | 2 | 504 | 88 | 92 |
| v2ext | ML-DSA-44 | 64 | 11 | 2,738 | 475 | 500 |
| v2ext | ML-DSA-65 | 64 | 14 | 3,693 | 641 | 673 |
| v2ext | ML-DSA-87 | 64 | 20 | 5,143 | 893 | 938 |

Network + ground station = challenge-to-verified time minus the drone's signing time (per message, then median). Transfer = time between the first and the last packet of the signed message in the capture.

All runs: 1200 authentications, 1200 verified by the ground station, 0 lost (no complete answer within 5 s).
