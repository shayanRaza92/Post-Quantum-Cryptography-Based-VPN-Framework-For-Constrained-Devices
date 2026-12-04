# Test 4: attacking the encrypted tunnel and rekeying

**Question:** after the handshake, can an attacker change, replay or reorder encrypted messages, or keep using an old key after a rekey?

This test runs **offline**. It imports the real `SecureTunnel` class from `PQC_VPN/laptop_server/secure_tunnel.py` and builds a matching client and server tunnel with a fixed test key. Each script makes one change and checks that the real code refuses it (`TunnelError`). No network, gateway or ESP32 is needed, so it is safe to repeat.

| Script | What it does | The secure answer |
|---|---|---|
| `run_ciphertext_tamper.py` | Changes one byte of the encrypted data, then of the 16-byte tag | Refused: the tag check fails |
| `run_replay_reorder.py` | Sends a message twice, skips a number, swaps two messages | Refused: the number must go up by exactly 1 |
| `run_nonce_uniqueness.py` | Encrypts many messages and checks every nonce (direction + number) | No nonce is used twice with the same key. The two directions differ, and a rekey starts again from 0 with a new key |
| `run_cross_direction.py` | Feeds a message back in the direction it came from | Refused: each direction has its own key |
| `run_rekey_security.py` | Rekeys, then tries a message made with the old key, and a wrong rekey number | Both refused |

The shared code is in `modules/tunnel_harness.py`. The ESP32 version (`PQC_VPN/esp32_client/SecureTunnel.cpp`) follows the same rules, so these results also predict its behaviour.

## How to run

```bash
cd PEN_Testing/04_AES_GCM_Tunnel_Security
python scripts/run_ciphertext_tamper.py --dry-run
python scripts/run_ciphertext_tamper.py --run
```

## Pass or fail

* **Pass:** every change in the table is refused, and no (key, nonce) pair repeats.
* **Fail:** a changed, replayed or reordered message is accepted, a nonce repeats, or an old key still works after a rekey.
