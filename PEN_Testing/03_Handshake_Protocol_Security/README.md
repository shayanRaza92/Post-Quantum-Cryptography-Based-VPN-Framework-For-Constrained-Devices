# Test 3: attacking the handshake

**Question:** can an attacker get through the four-message handshake, or take over a session, by changing, replaying or swapping parts of it?

Each script runs a real handshake against our lab gateway and changes exactly one thing. The honest parts are built with the real VPN code (`modules/handshake_client.py`), so only the attacked part is different.

| Script | Attack | The secure answer |
|---|---|---|
| `run_mitm_tamper.py` | Change bytes in message 2 (random number, ML-KEM ciphertext or signature), or in a forwarded message 1 | The ESP32 refuses the gateway's signature, or the gateway refuses message 3 |
| `run_replay_attack.py` | Send a valid message 3 from an old session in a new session | `AUTH_NO`: each session has fresh random numbers inside the signed data |
| `run_downgrade_attack.py` | Send message 1 with another version or algorithm ID (for example `0x01`, classical) | The gateway closes the connection before any crypto |
| `run_key_substitution.py` | Use a registered device name but sign with another key, or swap the ML-KEM ciphertext | `AUTH_NO` |

`modules/protocol_constants.py` holds the message sizes and checks them against `PQC_VPN/laptop_server/config.py`.

The code under test:
* `tunnel_session.py` and `crypto_engine.py` in `PQC_VPN/laptop_server/`;
* `AuthManager.cpp` on the ESP32, which checks the gateway's signature before it opens the ciphertext.

## How to run

You need the built native libraries in `PQC_VPN/laptop_server/`, and `config.json` set to your own lab gateway.

```bash
cd PEN_Testing/03_Handshake_Protocol_Security
python modules/protocol_constants.py
python scripts/run_downgrade_attack.py --dry-run
python scripts/run_downgrade_attack.py --run
```

Capturing each run with Wireshark gives extra evidence.

## Pass or fail

* **Pass:** every attack in the table ends in a refusal.
* **Fail:** any attack ends in `AUTH_OK` or a working session.
