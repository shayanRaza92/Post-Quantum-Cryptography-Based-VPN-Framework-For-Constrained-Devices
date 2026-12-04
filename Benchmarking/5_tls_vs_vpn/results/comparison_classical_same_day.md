
### Classical: Non_PQC_VPN vs TLS 1.3 with X25519 + Ed25519

VPN runs: 1, TLS runs: 1

| | Our VPN | Mutual TLS 1.3 | TLS / VPN |
|---|---|---|---|
| Handshake time (median) | 98.9 ms | 158.0 ms | 1.60x |
| Handshake time (p95) | 201.0 ms | 235.2 ms | 1.17x |
| TCP connect + handshake (median) | 153.8 ms | 233.8 ms | 1.52x |
| Handshake failures (of 100) | 0 | 0 |  |
| Bytes on the wire per handshake | 346 B | 1,383 B | 4.00x |
| Round trip, 64 B message (median) | 16.01 ms | 20.86 ms | 1.30x |
| Round trip, 1023 B message (median) | 22.78 ms | 25.35 ms | 1.11x |
| Added delay vs plain TCP, 64 B | 0.35 ms | 0.94 ms |  |
| Added delay vs plain TCP, 1023 B | 2.03 ms | 6.11 ms |  |
| Heap peak used (whole run) | 125,440 B | 188,020 B | 1.50x |
| Task stack never used (of 64 KB) | 3,360 B | 62,748 B |  |
| Firmware size (flash) | 1,046,096 B | 1,143,680 B | 1.09x |

Ratio above 1: TLS is bigger or slower. Below 1: TLS is smaller or faster.
Note: both use AES-256-GCM, but the VPN's tunnel uses mbedTLS (may use the ESP32's AES hardware),
while wolfSSL here uses software AES. Handshake crypto is software in both.
