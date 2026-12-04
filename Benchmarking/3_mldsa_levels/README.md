# 3. The three ML-DSA levels on the ESP32

Our VPN uses ML-DSA-44. This test also measures the two stronger levels, ML-DSA-65 and ML-DSA-87, to show what a higher level would cost on the ESP32. Ed25519 is measured in the same run as the classical reference.

* Sketch: `mldsa_levels/mldsa_levels.ino`, about 10 minutes.
* Library: `../arduino_libraries/MLDSA_Levels`. It has the same mldsa-native v2.1.0 code and settings as the VPN's `MLDSA44` library, with all three levels in one build.
* Method: the same as in [`../1_authentication/`](../1_authentication/README.md). Before timing, each level's public key and fixed signature must match dilithium-py byte for byte.

## Results (median of 1,000 runs, ms)

| Algorithm | Make key | Sign | Verify | Sign p99 | Most stack | Public key | Signature |
|---|---:|---:|---:|---:|---:|---:|---:|
| Ed25519 | 8.1 | 9.6 | 19.8 | 9.6 | 3.2 KB | 32 B | 64 B |
| **ML-DSA-44** | 13.1 | 54.9 | 13.4 | 292 | 11.3 KB | 1,312 B | 2,420 B |
| ML-DSA-65 | 22.6 | 91.5 | 22.5 | 546 | 13.4 KB | 1,952 B | 3,309 B |
| ML-DSA-87 | 38.7 | 139 | 38.4 | 764 | 15.6 KB | 2,592 B | 4,627 B |

* Each step up costs about 1.5-1.7 times more time and about 1.4 times more bytes in every handshake.
* Signing time jumps around more at higher levels: the slowest ML-DSA-87 signature took 1.6 s.
* No level uses heap. Even ML-DSA-87 needs only about 16 KB of stack.
* ML-DSA-44 is the best fit for the ESP32: the fastest and smallest level, with security comparable to the classical algorithms it replaces.

Full table: `results/mldsa_levels_run1/results.md`.
