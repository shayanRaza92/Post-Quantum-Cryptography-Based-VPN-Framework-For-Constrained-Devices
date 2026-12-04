# 2. Key exchange on the ESP32

In the handshake, the ESP32 and the gateway agree on a secret key without ever sending it. This test times the key-exchange algorithms on the ESP32 alone (no Wi-Fi).

| Sketch | Algorithms | Time |
|---|---|:---:|
| `kex_x25519_vs_mlkem512/` | X25519 (classical VPN) vs ML-KEM-512 (post-quantum VPN, using the VPN's own `MLKEM512` library) | ~2 min |
| `kex_mlkem_levels/` | ML-KEM-512, -768, -1024, with X25519 as reference | ~4 min |
| `kex_classical/` | X25519, ECDH P-256, DH-3072 | ~35 min |

The method is the same as in [`../1_authentication/`](../1_authentication/README.md): 1,000 timed runs, every run saved, a known-answer test before timing, and stack and heap measured per step.

## How one key exchange is split up

Every run uses a fresh key pair, and every algorithm is split into the same three steps:

| Step | X25519, ECDH, DH | ML-KEM | Done by |
|---|---|---|---|
| `keygen` | make the ESP32's key pair | make the key pair | ESP32 |
| `respond` | make the other key pair and work out the secret | encapsulate (make the ciphertext and secret) | gateway |
| `finish` | work out the secret | decapsulate the ciphertext | ESP32 |

The ESP32's work in one handshake is **keygen + finish**. After every run, both sides must hold the same secret, or the run counts as wrong.

The known answers come from kyber-py (ML-KEM), Python `cryptography` (ECDH), Python `pow()` (DH) and RFC 7748 (X25519). They are made by `../tools/make_kat_vectors.py`.

## Results (median of 1,000 runs, ms)

| Algorithm | keygen | respond | finish | ESP32 per handshake | Most ESP32 stack | ESP32 sends | Gateway sends |
|---|---:|---:|---:|---:|---:|---:|---:|
| **ML-KEM-512** | 3.7 | 4.6 | 5.9 | **9.6** | 12.7 KB | 800 B | 768 B |
| ML-KEM-768 | 6.2 | 7.3 | 9.0 | 15.2 | 17.8 KB | 1,184 B | 1,088 B |
| ML-KEM-1024 | 9.4 | 10.8 | 13.0 | 22.4 | 24.0 KB | 1,568 B | 1,568 B |
| **X25519** | 8.4 | 25.2 | 16.8 | **25.2** | 1.2 KB | 32 B | 32 B |
| ECDH P-256 | 161 | 322 | 161 | 322 | 1.2 KB | 65 B | 65 B |
| DH-3072 | 319 | 637 | 318 | 637 | 0.4 KB | 384 B | 384 B |

* **ML-KEM-512 is 2.6 times faster than X25519** on the ESP32. Even ML-KEM-1024, the strongest level, is faster than X25519.
* **The cost of ML-KEM is size and stack**: it sends about 25 times more bytes than X25519 and needs about 13-24 KB of stack. The VPN's 64 KB task stack covers this easily.
* ECDH P-256 and DH-3072 are 13-25 times slower than X25519, so X25519 was the right classical choice.
* No algorithm needed heap, except ECDH (about 3.4 KB) and DH (about 1.7 KB).

Wi-Fi time is not part of this test. The full handshake over Wi-Fi is measured in [`../4_whole_vpn/`](../4_whole_vpn/README.md).

Full tables: `results/<run name>/results.md`.
