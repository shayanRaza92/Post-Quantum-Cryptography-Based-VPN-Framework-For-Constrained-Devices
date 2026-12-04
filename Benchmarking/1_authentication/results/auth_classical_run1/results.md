# Results of `auth_classical_run1.log`

Sketch: auth_classical (Ed25519, ECDSA-P256, RSA-3072)  
Board: ESP32-D0WD rev 100, 2 cores, 240 MHz; Arduino core 3.3.12, ESP-IDF v5.5.5  
Runs: 1000 (warm-up 5); total time 1568.2 s

## Checks

| Algorithm | Known-answer test | Runs where both sides agreed |
|---|---|---|
| Ed25519 | PASS | 1000 of 1000 |
| ECDSA-P256 | PASS | 1000 of 1000 |
| RSA-3072 | PASS | 1000 of 1000 |

## Time (ms)

| Algorithm | Operation | Median | 95% CI of median | Mean | CV | p95 | p99 | Max | n |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ed25519 | keygen | 7.88 | 7.87-7.88 | 7.88 | 0.0% | 7.88 | 7.88 | 7.88 | 1000 |
| Ed25519 | sign | 9.33 | 9.33-9.33 | 9.33 | 0.0% | 9.33 | 9.34 | 9.34 | 1000 |
| Ed25519 | verify | 19.75 | 19.74-19.77 | 19.75 | 0.8% | 20.01 | 20.12 | 20.21 | 1000 |
| ECDSA-P256 | keygen | 147.26 | 147.25-147.27 | 147.26 | 0.1% | 147.48 | 147.58 | 147.73 | 1000 |
| ECDSA-P256 | sign | 159.28 | 159.26-159.30 | 159.30 | 0.1% | 159.63 | 159.78 | 159.98 | 1000 |
| ECDSA-P256 | verify | 314.91 | 314.89-314.93 | 314.91 | 0.1% | 315.23 | 315.37 | 315.48 | 1000 |
| RSA-3072 | keygen | 14,064 | 10,752-17,543 | 15,047 | 51.5% | 29,537 | 37,328 | 37,328 | 30 |
| RSA-3072 | sign | 387.05 | 386.93-387.24 | 387.08 | 0.4% | 389.54 | 390.50 | 391.26 | 1000 |
| RSA-3072 | verify | 1.84 | 1.84-1.84 | 1.84 | 0.8% | 1.86 | 1.88 | 1.89 | 1000 |

## Memory (bytes)

Stack meter check: 16196 B for a 16,384-byte array; heap meter check: 4612 B for a 4,096-byte malloc.

| Algorithm | Operation | Stack | Peak heap |
|---|---|---:|---:|
| Ed25519 | keygen | 1,072 | 0 |
| Ed25519 | sign | 1,504 | 0 |
| Ed25519 | verify | 3,344 | 0 |
| ECDSA-P256 | keygen | 1,332 | 3,392 |
| ECDSA-P256 | sign | 1,876 | 3,808 |
| ECDSA-P256 | verify | 1,584 | 4,040 |
| RSA-3072 | keygen | 1,040 | 5,688 |
| RSA-3072 | sign | 1,072 | 8,884 |
| RSA-3072 | verify | 692 | 2,100 |

## Sizes (bytes)

* **Ed25519**: pk 32, sk 64, sig min 64, sig max 64
* **ECDSA-P256**: pk 65, sk 32, sig min 69, sig max 72
* **RSA-3072**: pk 384, sk 1,766, sig min 384, sig max 384
