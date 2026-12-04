# Results of `kex_classical_run1.log`

Sketch: kex_classical (X25519, ECDH-P256, DH-3072)  
Board: ESP32-D0WD rev 100, 2 cores, 240 MHz; Arduino core 3.3.12, ESP-IDF v5.5.5  
Runs: 1000 (warm-up 5); total time 1994.2 s

## Checks

| Algorithm | Known-answer test | Runs where both sides agreed |
|---|---|---|
| X25519 | PASS | 1000 of 1000 |
| ECDH-P256 | PASS | 1000 of 1000 |
| DH-3072 | PASS | 1000 of 1000 |

## Time (ms)

| Algorithm | Operation | Median | 95% CI of median | Mean | CV | p95 | p99 | Max | n |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| X25519 | keygen | 8.45 | 8.45-8.45 | 8.45 | 0.0% | 8.45 | 8.45 | 8.46 | 1000 |
| X25519 | respond | 25.15 | 25.15-25.15 | 25.15 | 0.0% | 25.15 | 25.16 | 25.16 | 1000 |
| X25519 | finish | 16.78 | 16.78-16.78 | 16.78 | 0.0% | 16.78 | 16.78 | 16.78 | 1000 |
| X25519 | esp32_handshake | 25.22 | 25.22-25.22 | 25.22 | 0.0% | 25.23 | 25.23 | 25.23 | 1000 |
| X25519 | total | 50.37 | 50.37-50.37 | 50.37 | 0.0% | 50.38 | 50.38 | 50.39 | 1000 |
| ECDH-P256 | keygen | 160.71 | 160.69-160.72 | 160.71 | 0.1% | 161.05 | 161.18 | 161.29 | 1000 |
| ECDH-P256 | respond | 321.62 | 321.59-321.66 | 321.34 | 0.3% | 322.27 | 322.61 | 322.91 | 1000 |
| ECDH-P256 | finish | 160.91 | 160.89-160.96 | 160.63 | 0.6% | 161.58 | 161.76 | 161.82 | 1000 |
| ECDH-P256 | esp32_handshake | 321.61 | 321.57-321.65 | 321.35 | 0.3% | 322.36 | 322.63 | 322.87 | 1000 |
| ECDH-P256 | total | 643.09 | 642.98-643.17 | 642.68 | 0.2% | 644.27 | 644.65 | 645.37 | 1000 |
| DH-3072 | keygen | 318.80 | 318.64-318.99 | 318.81 | 0.6% | 321.89 | 323.14 | 323.96 | 1000 |
| DH-3072 | respond | 637.42 | 637.27-637.69 | 637.51 | 0.6% | 643.49 | 645.56 | 653.14 | 1000 |
| DH-3072 | finish | 318.48 | 318.34-318.68 | 318.49 | 0.6% | 321.59 | 322.82 | 323.63 | 1000 |
| DH-3072 | esp32_handshake | 637.29 | 636.99-637.67 | 637.30 | 0.6% | 643.48 | 645.96 | 647.59 | 1000 |
| DH-3072 | total | 1,275 | 1,274-1,275 | 1,275 | 0.4% | 1,284 | 1,288 | 1,290 | 1000 |

## Memory (bytes)

Stack meter check: 16196 B for a 16,384-byte array; heap meter check: 4612 B for a 4,096-byte malloc.

| Algorithm | Operation | Stack | Peak heap |
|---|---|---:|---:|
| X25519 | keygen | 1,200 | 0 |
| X25519 | respond | 1,200 | 0 |
| X25519 | finish | 976 | 0 |
| ECDH-P256 | keygen | 1,184 | 3,340 |
| ECDH-P256 | respond | 1,344 | 3,432 |
| ECDH-P256 | finish | 1,188 | 3,416 |
| DH-3072 | keygen | 420 | 1,260 |
| DH-3072 | respond | 420 | 1,680 |
| DH-3072 | finish | 388 | 1,680 |

## Sizes (bytes)

* **X25519**: initiator sends 32, responder sends 32, initiator secret key 32, shared secret 32
* **ECDH-P256**: initiator sends 65, responder sends 65, initiator secret key 32, shared secret 32
* **DH-3072**: initiator sends 384, responder sends 384, initiator secret key 384, shared secret 384
