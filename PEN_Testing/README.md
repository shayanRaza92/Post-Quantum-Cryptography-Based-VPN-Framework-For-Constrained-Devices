# Security tests for the post-quantum VPN

These tests try to break the post-quantum VPN in [`../PQC_VPN/`](../PQC_VPN/README.md): its keys, its handshake, its encrypted tunnel and its gateway. They are only meant for our own boards and our own lab network.

**Status:**
* **Run:** the tests that touch no device or network: Test 4 (offline tunnel checks) and Test 6 (quantum threat demo, results in [`06_Quantum_Threat_Demo/results/`](06_Quantum_Threat_Demo/results/)).
* **Prepared but not run yet:** Tests 1, 2, 3 and 5. The scripts are written against the real VPN code.

## The tests

| # | Folder | What it tries |
|---|---|---|
| 1 | [`01_Server_Key_Security/`](01_Server_Key_Security/README.md) | Find the gateway's private key or Wi-Fi passwords in the code or git history |
| 2 | [`02_ESP32_Hardware_Security/`](02_ESP32_Hardware_Security/README.md) | Read an ESP32's private key out of its flash |
| 3 | [`03_Handshake_Protocol_Security/`](03_Handshake_Protocol_Security/README.md) | Change, replay or downgrade handshake messages, or swap keys |
| 4 | [`04_AES_GCM_Tunnel_Security/`](04_AES_GCM_Tunnel_Security/README.md) | Change, replay or reorder encrypted messages, and reuse old keys after a rekey |
| 5 | [`05_Gateway_DoS_Resilience/`](05_Gateway_DoS_Resilience/README.md) | Overload the gateway with connections and half-finished handshakes |
| 6 | [`06_Quantum_Threat_Demo/`](06_Quantum_Threat_Demo/README.md) | A small quantum simulation: Shor's algorithm breaks RSA and elliptic curves, but not ML-KEM or ML-DSA |

Each folder has `scripts/` (the tests), `reports/` (their output, empty until a test is run) and, for Tests 3-5, `modules/` (shared code). `common/` loads the settings and finds the real VPN code.

## Safety rules

* Every script that talks to a device does nothing by default (`--dry-run`). It only acts with `--run`, and only if `config.json` says `"authorised": true`.
* The overload test (Test 5) has small fixed limits and cannot flood without end.
* No test changes the VPN code, its keys or its settings.
* More detail: [`TESTING_METHODOLOGY.md`](TESTING_METHODOLOGY.md).

## How to run

```bash
cd PEN_Testing
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp config.example.json config.json      # set your own lab gateway, then "authorised": true
```

Test 3 also needs the native libraries: run `../PQC_VPN/laptop_server/build_native_libs.sh` once.

Then read the test's README and run its script with `--dry-run` first. Record each run with [`TEST_RESULTS_TEMPLATE.md`](TEST_RESULTS_TEMPLATE.md).
