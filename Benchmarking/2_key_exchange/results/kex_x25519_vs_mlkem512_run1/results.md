# Results of `kex_x25519_vs_mlkem512_run1.log`

Sketch: kex_bench_x25519_vs_mlkem512 (X25519 vs ML-KEM-512)  
Board: ESP32-D0WD rev 100, 2 cores, 240 MHz; Arduino core 3.3.12, ESP-IDF v5.5.5  
Runs: 1000 (warm-up 5); total time 71.1 s

## Checks

| Algorithm | Known-answer test | Runs where both sides agreed |
|---|---|---|
| X25519 | PASS | 1000 of 1000 |
| ML-KEM-512 | PASS | 1000 of 1000 |

## Time (ms)

| Algorithm | Operation | Median | 95% CI of median | Mean | CV | p95 | p99 | Max | n |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| X25519 | keygen | 8.20 | 8.20-8.20 | 8.20 | 0.0% | 8.21 | 8.21 | 8.21 | 1000 |
| X25519 | respond | 24.84 | 24.84-24.85 | 24.85 | 0.0% | 24.85 | 24.86 | 24.86 | 1000 |
| X25519 | finish | 16.77 | 16.77-16.77 | 16.77 | 0.0% | 16.77 | 16.77 | 16.78 | 1000 |
| X25519 | esp32_handshake | 24.97 | 24.97-24.97 | 24.97 | 0.0% | 24.98 | 24.98 | 24.98 | 1000 |
| X25519 | total | 49.82 | 49.81-49.82 | 49.82 | 0.0% | 49.83 | 49.83 | 49.83 | 1000 |
| ML-KEM-512 | keygen | 3.71 | 3.71-3.71 | 3.73 | 1.8% | 3.72 | 4.09 | 4.09 | 1000 |
| ML-KEM-512 | respond | 4.62 | 4.62-4.62 | 4.63 | 1.4% | 4.62 | 4.99 | 4.99 | 1000 |
| ML-KEM-512 | finish | 5.86 | 5.86-5.86 | 5.87 | 1.1% | 5.87 | 6.23 | 6.23 | 1000 |
| ML-KEM-512 | esp32_handshake | 9.58 | 9.58-9.58 | 9.60 | 1.4% | 9.58 | 10.32 | 10.33 | 1000 |
| ML-KEM-512 | total | 14.20 | 14.19-14.20 | 14.23 | 1.4% | 14.20 | 15.31 | 15.31 | 1000 |

## Memory (bytes)

Stack meter check: 16196 B for a 16,384-byte array; heap meter check: 4612 B for a 4,096-byte malloc.

| Algorithm | Operation | Stack | Peak heap |
|---|---|---:|---:|
| X25519 | keygen | 1,200 | 0 |
| X25519 | respond | 1,200 | 0 |
| X25519 | finish | 976 | 0 |
| ML-KEM-512 | keygen | 9,728 | 0 |
| ML-KEM-512 | respond | 12,352 | 0 |
| ML-KEM-512 | finish | 13,056 | 0 |

## Sizes (bytes)

* **X25519**: initiator sends 32, responder sends 32, initiator secret key 32, shared secret 32
* **ML-KEM-512**: initiator sends 800, responder sends 768, initiator secret key 1,632, shared secret 32
