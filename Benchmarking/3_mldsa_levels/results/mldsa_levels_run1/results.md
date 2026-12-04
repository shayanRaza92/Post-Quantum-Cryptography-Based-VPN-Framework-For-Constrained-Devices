# Results of `mldsa_levels_run1.log`

Sketch: mldsa_levels (Ed25519, ML-DSA-44/65/87)  
Board: ESP32-D0WD rev 100, 2 cores, 240 MHz; Arduino core 3.3.12, ESP-IDF v5.5.5  
Runs: 1000 (warm-up 5); total time 604.2 s

## Checks

| Algorithm | Known-answer test | Runs where both sides agreed |
|---|---|---|
| Ed25519 | PASS | 1000 of 1000 |
| ML-DSA-44 | PASS | 1000 of 1000 |
| ML-DSA-65 | PASS | 1000 of 1000 |
| ML-DSA-87 | PASS | 1000 of 1000 |

## Time (ms)

| Algorithm | Operation | Median | 95% CI of median | Mean | CV | p95 | p99 | Max | n |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ed25519 | keygen | 8.09 | 8.09-8.09 | 8.09 | 0.0% | 8.10 | 8.10 | 8.10 | 1000 |
| Ed25519 | sign | 9.63 | 9.63-9.63 | 9.63 | 0.0% | 9.64 | 9.64 | 9.64 | 1000 |
| Ed25519 | verify | 19.77 | 19.75-19.78 | 19.76 | 0.8% | 20.00 | 20.09 | 20.16 | 1000 |
| ML-DSA-44 | keygen | 13.14 | 13.14-13.14 | 13.11 | 0.8% | 13.14 | 13.14 | 13.14 | 1000 |
| ML-DSA-44 | sign | 54.88 | 53.84-57.08 | 73.87 | 80.4% | 182.39 | 292.03 | 444.88 | 1000 |
| ML-DSA-44 | verify | 13.43 | 13.43-13.43 | 13.43 | 0.0% | 13.44 | 13.44 | 13.44 | 1000 |
| ML-DSA-65 | keygen | 22.60 | 22.60-22.60 | 22.60 | 0.0% | 22.60 | 22.61 | 22.61 | 1000 |
| ML-DSA-65 | sign | 91.52 | 87.15-108.89 | 136.98 | 86.6% | 372.71 | 545.98 | 807.28 | 1000 |
| ML-DSA-65 | verify | 22.48 | 22.48-22.48 | 22.48 | 0.0% | 22.48 | 22.48 | 22.48 | 1000 |
| ML-DSA-87 | keygen | 38.74 | 38.74-38.74 | 38.68 | 0.4% | 38.74 | 38.74 | 38.74 | 1000 |
| ML-DSA-87 | sign | 139.25 | 136.10-141.85 | 187.08 | 87.4% | 519.86 | 763.83 | 1,583 | 1000 |
| ML-DSA-87 | verify | 38.39 | 38.39-38.39 | 38.39 | 0.0% | 38.40 | 38.40 | 38.40 | 1000 |

## Memory (bytes)

Stack meter check: 16196 B for a 16,384-byte array; heap meter check: 4612 B for a 4,096-byte malloc.

| Algorithm | Operation | Stack | Peak heap |
|---|---|---:|---:|
| Ed25519 | keygen | 1,072 | 0 |
| Ed25519 | sign | 1,504 | 0 |
| Ed25519 | verify | 3,296 | 0 |
| ML-DSA-44 | keygen | 9,312 | 0 |
| ML-DSA-44 | sign | 11,616 | 0 |
| ML-DSA-44 | verify | 11,264 | 0 |
| ML-DSA-65 | keygen | 10,336 | 0 |
| ML-DSA-65 | sign | 13,696 | 0 |
| ML-DSA-65 | verify | 12,336 | 0 |
| ML-DSA-87 | keygen | 12,400 | 0 |
| ML-DSA-87 | sign | 16,000 | 0 |
| ML-DSA-87 | verify | 14,656 | 0 |

## Sizes (bytes)

* **Ed25519**: pk 32, sk 64, sig min 64, sig max 64
* **ML-DSA-44**: pk 1,312, sk 2,560, sig min 2,420, sig max 2,420
* **ML-DSA-65**: pk 1,952, sk 4,032, sig min 3,309, sig max 3,309
* **ML-DSA-87**: pk 2,592, sk 4,896, sig min 4,627, sig max 4,627
