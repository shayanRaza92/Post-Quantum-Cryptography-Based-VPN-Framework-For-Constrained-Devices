# Test 5: overloading the gateway

**Question:** can one attacker use up the gateway's capacity, so that real ESP32s can no longer connect?

**Why it matters:** each handshake costs the gateway an ML-KEM encapsulation and an ML-DSA signature, while the attacker only has to open a connection. To limit this, `PQC_VPN/laptop_server/config.py` sets:

| Limit | Value |
|---|---|
| Handshakes at the same time | 8 in total, 2 per IP |
| New connections per IP | 5 every 10 seconds |
| Time to finish a handshake | 15 seconds |

This test checks that these limits really hold, and that a failed handshake frees its slot. It probes the limits. It does not try to take the gateway down.

| Script | What it does | The secure answer |
|---|---|---|
| `probe_concurrent_handshakes.py` | Starts many handshakes and never finishes them | At most 8 in progress (2 per IP); the rest are refused |
| `probe_rate_limit.py` | Opens many short connections quickly | The 6th connection within 10 s is refused |
| `probe_slowloris.py` | Sends message 1 very slowly | Dropped after about 15 s, and the slot is free again |

Every script caps its numbers at the small limits in `config.json` (`dos_max_requests`, `dos_max_concurrent`), and none of them runs forever. The shared code is in `modules/dos_common.py`.

## How to run

```bash
cd PEN_Testing/05_Gateway_DoS_Resilience
python scripts/probe_concurrent_handshakes.py --dry-run
python scripts/probe_concurrent_handshakes.py --run
```

Only run this against your own gateway, on a separate lab network.

## Pass or fail

* **Pass:**
  * the limits hold;
  * a stalled handshake is dropped after about 15 s;
  * a real ESP32 connects right after the probe stops;
  * the gateway and the other sessions keep running the whole time.
* **Fail:** a limit is not enforced, a failed handshake keeps its slot for good, or one client brings down the gateway or another session.
