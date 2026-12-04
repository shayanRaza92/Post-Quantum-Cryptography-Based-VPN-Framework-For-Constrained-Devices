# How the security tests are done

## Goal

Check that the post-quantum VPN in `../PQC_VPN/` keeps the promises it was built for, by trying to break each one on our own lab setup:

| Test | Promise | Threat type (STRIDE) |
|---|---|---|
| 1 | The gateway's private key cannot be found in the code or config | Information disclosure |
| 2 | A device's private key cannot be read from its flash | Tampering, information disclosure |
| 3 | Only real, unchanged handshakes succeed | Spoofing, tampering |
| 4 | Encrypted messages cannot be read, changed, replayed or reordered | Tampering |
| 5 | One attacker cannot lock real devices out | Denial of service |
| 6 | The key exchange still holds against a quantum computer | Information disclosure (later) |

## Order: safe steps first

The steps follow the usual order from the OWASP Testing Guide, PTES and NIST SP 800-115:

| Step | What | Risk | Status |
|---|---|---|---|
| A | Read the VPN code; map the message formats and limits | none | done |
| B | Look for secrets in files and history (Test 1); check the ESP32 settings (Test 2) | none | scripts ready |
| C | Offline checks that use the real VPN code with no network (Tests 4 and 6) | none | done |
| D | Attacks on our own lab gateway (Tests 3 and 5) | controlled | scripts ready, not run |
| E | ESP32 hardware checks on our own board (Test 2) | physical | not run |

## Rules

* **Own targets only.** A script only acts on a target if `config.json` names it and says `"authorised": true`. The target must be our own gateway and ESP32s, on a separate lab network.
* **Dry run by default.** Scripts only describe what they would do, unless they get `--run`.
* **No flooding.** Test 5 has small, fixed limits.
* **Nothing destructive.** No flash erasing, no eFuse burning, no changes to the VPN code, keys or settings.
* **Separate Python environment.** Use `PEN_Testing/.venv`, so the VPN's own packages stay untouched.
* **Output stays in each test's `reports/` folder.**

## Evidence

For each run, keep:
* the exact command and target;
* the time;
* the raw output (and a packet capture where it helps);
* a pass or fail against the test's README.

[`TEST_RESULTS_TEMPLATE.md`](TEST_RESULTS_TEMPLATE.md) has a form for this.

## Out of scope

The classical VPN folders, the Wi-Fi network itself, the laptop's operating system beyond the gateway program, and anything we do not own.
