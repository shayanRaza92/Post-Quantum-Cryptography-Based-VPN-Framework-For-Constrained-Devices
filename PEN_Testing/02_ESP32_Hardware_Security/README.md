# Test 2: reading an ESP32's private key from its flash

**Question:** can someone holding one of our ESP32s copy its private key and pretend to be that device?

**Why it matters:** each ESP32's identity is a 32-byte ML-DSA-44 seed. It is saved in flash (NVS namespace `vpn_pqc_id`, key `mldsa44_seed`), and the full private key is rebuilt from it in RAM at start-up (see `PQC_VPN/esp32_client/DeviceIdentity.cpp`). On a normal development board, flash encryption is off. So `esptool.py` could read the seed out, and with it someone could sign as that device.

## What the test does

In this stage no flash is read and nothing is written to the board.

* `scripts/inspect_firmware_storage.py` reads the firmware code and prints where and how the seed is stored. No board is needed.
* `scripts/esp32_security_checklist.py` prints the `espefuse.py` and `esptool.py` commands that show whether flash encryption, Secure Boot and the debug ports (JTAG, UART download) are switched on. It also explains how to read their output.

```bash
cd PEN_Testing/02_ESP32_Hardware_Security
python scripts/inspect_firmware_storage.py
python scripts/esp32_security_checklist.py
# later, on our own board:  espefuse.py --port /dev/ttyUSB0 summary
```

Dumping the flash and burning eFuses are deliberately left out.

## Pass or fail

* **Pass:** flash encryption and Secure Boot v2 are on, and JTAG is off. A flash dump then only shows encrypted data.
* **Fail:** flash encryption is off, so the seed can be read and the device copied.

**Expected result:** fail on a development board.

**Fix:** turn on flash encryption (release mode) and Secure Boot v2, and turn off JTAG. These eFuse changes cannot be undone, so they belong on finished devices, not on test boards.
