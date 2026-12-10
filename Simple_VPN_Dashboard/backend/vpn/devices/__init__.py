"""
Real ESP32 boards on USB: detection, identification (MAC), fixed device IDs, firmware builds from
temporary copies of the existing sketches, flashing with arduino-cli, serial output, and
provisioning of the boards' public keys into the gateways' allowlists.

The repo's sketches, config.h files and laptop_server code are never modified. The only original
files written are the two authorized_devices.json allowlists (backed up first, written atomically,
every change audited).
"""
