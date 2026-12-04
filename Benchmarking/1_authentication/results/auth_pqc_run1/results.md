# Results of `auth_pqc_run1.log`

Sketch: auth_pqc (Ed25519 vs ML-DSA-44)  
Board: ESP32-D0WD rev 100, 2 cores, 240 MHz; Arduino core 3.3.12, ESP-IDF v5.5.5  
Runs: 1000 (warm-up 5); total time 149.5 s

## Checks

| Algorithm | Known-answer test | Runs where both sides agreed |
|---|---|---|
| Ed25519 | PASS | 1000 of 1000 |
| ML-DSA-44 | PASS | 1000 of 1000 |

## Time (ms)

| Algorithm | Operation | Median | 95% CI of median | Mean | CV | p95 | p99 | Max | n |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ed25519 | keygen | 7.81 | 7.81-7.81 | 7.81 | 0.0% | 7.81 | 7.82 | 7.82 | 1000 |
| Ed25519 | sign | 9.38 | 9.38-9.38 | 9.38 | 0.0% | 9.39 | 9.39 | 9.39 | 1000 |
| Ed25519 | verify | 19.80 | 19.79-19.81 | 19.79 | 0.8% | 20.04 | 20.11 | 20.31 | 1000 |
| ML-DSA-44 | keygen | 13.14 | 13.14-13.14 | 13.10 | 0.9% | 13.14 | 13.14 | 13.14 | 1000 |
| ML-DSA-44 | sign | 55.45 | 53.22-57.97 | 76.61 | 82.5% | 209.32 | 310.23 | 447.73 | 1000 |
| ML-DSA-44 | verify | 13.44 | 13.44-13.44 | 13.44 | 0.0% | 13.44 | 13.44 | 13.44 | 1000 |

## Memory (bytes)

Stack meter check: 16196 B for a 16,384-byte array; heap meter check: 4612 B for a 4,096-byte malloc.

| Algorithm | Operation | Stack | Peak heap |
|---|---|---:|---:|
| Ed25519 | keygen | 1,072 | 0 |
| Ed25519 | sign | 1,504 | 0 |
| Ed25519 | verify | 3,344 | 0 |
| ML-DSA-44 | keygen | 9,376 | 0 |
| ML-DSA-44 | sign | 11,680 | 0 |
| ML-DSA-44 | verify | 11,328 | 0 |

## Sizes (bytes)

* **Ed25519**: pk 32, sk 64, sig min 64, sig max 64
* **ML-DSA-44**: pk 1,312, sk 2,560, sig min 2,420, sig max 2,420
