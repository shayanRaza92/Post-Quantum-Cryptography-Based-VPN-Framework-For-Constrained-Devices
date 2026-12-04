# 1. Authentication (signatures) on the ESP32

In the handshake, the ESP32 and the gateway prove who they are by signing. This test times the signature algorithms on the ESP32 alone (no Wi-Fi).

| Sketch | Algorithms | Time |
|---|---|:---:|
| `auth_pqc/` | Ed25519 (classical VPN) vs ML-DSA-44 (post-quantum VPN, using the VPN's own `MLDSA44` library) | ~3 min |
| `auth_classical/` | Ed25519, ECDSA P-256, RSA-3072 | ~25 min |

The three ML-DSA levels are compared in [`../3_mldsa_levels/`](../3_mldsa_levels/README.md).

## Method (the same for every algorithm test)

* ESP32 at 240 MHz, Wi-Fi and Bluetooth off. Each algorithm runs in a fresh task on core 1.
* 5 warm-up runs, then 1,000 timed runs of key generation, signing and verifying. RSA key generation gets 30 runs, because one key can take more than 30 s.
* Every run signs a different 64-byte message. All algorithms get the same 1,000 messages.
* Before timing, each algorithm must give the same answer as an independent reference (known-answer test): RFC 8032 for Ed25519, RFC 6979 for ECDSA, OpenSSL for RSA, dilithium-py for ML-DSA-44. A changed signature and a changed message must be refused.
* Every run is saved, so the laptop works out the median, 95% confidence interval, p95, p99 and max.
* Stack and peak heap are measured for each operation separately, with the empty-task baseline taken off.

## Results (median of 1,000 runs, ms)

| Algorithm | Make key | Sign | Verify | Sign p99 | Most stack | Public key | Signature |
|---|---:|---:|---:|---:|---:|---:|---:|
| Ed25519 | 7.8 | 9.4 | 19.8 | 9.4 | 3.3 KB | 32 B | 64 B |
| ML-DSA-44 | 13.1 | 55.5 | 13.4 | 310 | 11.4 KB | 1,312 B | 2,420 B |
| ECDSA P-256 | 147 | 159 | 315 | 160 | 1.8 KB | 65 B | 69-72 B |
| RSA-3072 | 14,064 | 387 | 1.8 | 390 | 1.0 KB | 384 B | 384 B |

* **Ed25519 is the fastest classical choice**, which is why the classical VPN uses it.
* **ML-DSA-44 is still fast**: sign + verify is about 69 ms, much less than ECDSA (474 ms) or RSA (389 ms). Its cost is size: the signature is 38 times bigger than Ed25519's.
* **ML-DSA-44 signing time jumps around** (median 55 ms, but up to 448 ms). That is normal: ML-DSA retries until it finds a good signature, and the number of retries is random.
* **RSA key generation** took 3-37 s, because finding big primes takes a random number of tries.
* ML-DSA-44 and Ed25519 use no heap. ECDSA and RSA use 2-9 KB of heap. These heap numbers include about 0.5 KB that the meter always reads too high.

Full tables: `results/auth_pqc_run1/results.md` and `results/auth_classical_run1/results.md`.
