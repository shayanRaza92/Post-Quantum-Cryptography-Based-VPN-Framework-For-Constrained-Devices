# Results of `kex_mlkem_levels_run1.log`

Sketch: kex_bench_mlkem_levels (X25519, ML-KEM-512/768/1024)  
Board: ESP32-D0WD rev 100, 2 cores, 240 MHz; Arduino core 3.3.12, ESP-IDF v5.5.5  
Runs: 1000 (warm-up 5); total time 134.8 s

## Checks

| Algorithm | Known-answer test | Runs where both sides agreed |
|---|---|---|
| X25519 | PASS | 1000 of 1000 |
| ML-KEM-512 | PASS | 1000 of 1000 |
| ML-KEM-768 | PASS | 1000 of 1000 |
| ML-KEM-1024 | PASS | 1000 of 1000 |

## Time (ms)

| Algorithm | Operation | Median | 95% CI of median | Mean | CV | p95 | p99 | Max | n |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| X25519 | keygen | 8.44 | 8.44-8.44 | 8.44 | 0.0% | 8.44 | 8.45 | 8.45 | 1000 |
| X25519 | respond | 25.16 | 25.16-25.16 | 25.16 | 0.0% | 25.16 | 25.17 | 25.17 | 1000 |
| X25519 | finish | 16.77 | 16.77-16.77 | 16.77 | 0.0% | 16.78 | 16.78 | 16.78 | 1000 |
| X25519 | esp32_handshake | 25.21 | 25.21-25.21 | 25.21 | 0.0% | 25.22 | 25.22 | 25.22 | 1000 |
| X25519 | total | 50.37 | 50.37-50.37 | 50.37 | 0.0% | 50.38 | 50.38 | 50.39 | 1000 |
| ML-KEM-512 | keygen | 3.71 | 3.71-3.71 | 3.72 | 1.7% | 3.72 | 4.09 | 4.09 | 1000 |
| ML-KEM-512 | respond | 4.62 | 4.62-4.62 | 4.63 | 1.3% | 4.62 | 4.99 | 4.99 | 1000 |
| ML-KEM-512 | finish | 5.86 | 5.86-5.86 | 5.87 | 1.1% | 5.86 | 6.23 | 6.23 | 1000 |
| ML-KEM-512 | esp32_handshake | 9.58 | 9.58-9.58 | 9.60 | 1.3% | 9.58 | 10.32 | 10.32 | 1000 |
| ML-KEM-512 | total | 14.19 | 14.19-14.19 | 14.23 | 1.3% | 14.20 | 15.31 | 15.31 | 1000 |
| ML-KEM-768 | keygen | 6.24 | 6.24-6.24 | 6.27 | 1.5% | 6.61 | 6.62 | 6.98 | 1000 |
| ML-KEM-768 | respond | 7.28 | 7.28-7.28 | 7.31 | 1.3% | 7.66 | 7.66 | 8.03 | 1000 |
| ML-KEM-768 | finish | 8.99 | 8.99-8.99 | 9.01 | 1.0% | 9.36 | 9.36 | 9.73 | 1000 |
| ML-KEM-768 | esp32_handshake | 15.23 | 15.23-15.23 | 15.28 | 1.2% | 15.97 | 15.98 | 16.71 | 1000 |
| ML-KEM-768 | total | 22.52 | 22.52-22.52 | 22.59 | 1.2% | 23.63 | 23.64 | 24.75 | 1000 |
| ML-KEM-1024 | keygen | 9.42 | 9.42-9.42 | 9.46 | 1.3% | 9.79 | 9.79 | 10.16 | 1000 |
| ML-KEM-1024 | respond | 10.78 | 10.78-10.78 | 10.82 | 1.1% | 11.15 | 11.15 | 11.52 | 1000 |
| ML-KEM-1024 | finish | 12.95 | 12.95-12.95 | 12.99 | 0.9% | 13.32 | 13.33 | 13.69 | 1000 |
| ML-KEM-1024 | esp32_handshake | 22.37 | 22.37-22.37 | 22.45 | 1.1% | 23.11 | 23.12 | 23.85 | 1000 |
| ML-KEM-1024 | total | 33.14 | 33.14-33.15 | 33.28 | 1.1% | 34.26 | 34.27 | 35.37 | 1000 |

## Memory (bytes)

Stack meter check: 16400 B for a 16,384-byte array; heap meter check: 4612 B for a 4,096-byte malloc.

| Algorithm | Operation | Stack | Peak heap |
|---|---|---:|---:|
| X25519 | keygen | 1,200 | 0 |
| X25519 | respond | 1,200 | 0 |
| X25519 | finish | 1,024 | 0 |
| ML-KEM-512 | keygen | 9,696 | 0 |
| ML-KEM-512 | respond | 12,320 | 0 |
| ML-KEM-512 | finish | 13,024 | 0 |
| ML-KEM-768 | keygen | 14,048 | 0 |
| ML-KEM-768 | respond | 17,200 | 0 |
| ML-KEM-768 | finish | 18,224 | 0 |
| ML-KEM-1024 | keygen | 19,424 | 0 |
| ML-KEM-1024 | respond | 23,088 | 0 |
| ML-KEM-1024 | finish | 24,592 | 0 |

## Sizes (bytes)

* **X25519**: initiator sends 32, responder sends 32, initiator secret key 32, shared secret 32
* **ML-KEM-512**: initiator sends 800, responder sends 768, initiator secret key 1,632, shared secret 32
* **ML-KEM-768**: initiator sends 1,184, responder sends 1,088, initiator secret key 2,400, shared secret 32
* **ML-KEM-1024**: initiator sends 1,568, responder sends 1,568, initiator secret key 3,168, shared secret 32
