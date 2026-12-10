"""Serial output: masking of key material and the Wi-Fi name, and what is read from each line."""
import json
import os

import pytest

from vpn.core.events import EventBus, Phase
from vpn.devices.serial_monitor import BoardObservation, PortMonitor, make_masker, mask_hex, observe

SSID, PASSWORD = "HomeNetwork-5", "correct horse battery"


def test_mask_hex_hides_keys_and_previews_but_not_numbers():
    k = os.urandom(32).hex().upper()
    line = f"| {k}{' ' * 11} |"
    masked = mask_hex(line)
    assert k not in masked and k[:12] not in masked and "<32 B SHA256:" in masked
    assert mask_hex("K_c2s = 0A1B2C3D4E5F6071...  ok") == mask_hex("K_c2s = 0A1B2C3D4E5F6071...  ok")
    assert "0A1B2C3D4E5F6071" not in mask_hex("K_c2s = 0A1B2C3D4E5F6071...")
    assert "A1B2C3D4E5F6" not in mask_hex("ct A1B2C3D4E5F6..1122")
    assert mask_hex("STATUS_PING #123456789012 at 1700000000") == "STATUS_PING #123456789012 at 1700000000"
    assert mask_hex("SPI 0x1A2B3C4D epoch 1") == "SPI 0x1A2B3C4D epoch 1"
    assert "<7 hex chars" not in mask_hex("ABCDEF1234567")              # odd length still hidden
    assert "ABCDEF1234567" not in mask_hex("ABCDEF1234567")


def test_masker_hides_wifi_name_and_password():
    m = make_masker([SSID, PASSWORD])
    out = m(f"[WIFI] Connecting to {SSID} with {PASSWORD}")
    assert SSID not in out and PASSWORD not in out and "[WIFI] Connecting to" in out


@pytest.mark.parametrize("suite,size,banner", [("classical", 32, "                         Classical VPN"),
                                               ("mlkem512", 32, "  Post-Quantum Key Agreement VPN (Ed25519 + ML-KEM-512 + AES-256-GCM)")])
def test_observation_from_firmware_lines(suite, size, banner):
    obs = BoardObservation("/dev/cu.x")
    key = os.urandom(size)
    for line in (banner, "[WIFI] Connecting to x", "", "[WIFI] Connected.", "ESP32 IP : 192.168.1.57",
                 "Device ID  : esp32-07", "Public Key : " + key.hex().upper()):
        observe(obs, line)
    assert (obs.firmware, obs.device_id, obs.public_key, obs.key_suite, obs.ip) == (suite, "esp32-07", key, "ed25519",
                                                                                   "192.168.1.57")
    observe(obs, "[TUNNEL ACTIVE] AES-256-GCM encrypted channel ready.")
    assert obs.tunnel == "up"
    observe(obs, "[TUNNEL] Connection to gateway lost (closed, revoked, or replaced).")
    assert obs.tunnel == "down"
    assert key.hex()[:16] not in json.dumps(obs.to_dict())
    observe(obs, "Device Public Key : " + os.urandom(31).hex())            # wrong size: ignored
    assert obs.public_key == key


def test_monitor_publishes_masked_lines_only():
    bus = EventBus()
    mon = PortMonitor("/dev/cu.test", bus, make_masker([SSID, PASSWORD]), device_id="esp32-01")
    secret = os.urandom(32).hex().upper()
    pk = os.urandom(32).hex().upper()
    for line in ("Classical VPN", f"[WIFI] Connecting to {SSID}", f"| {secret} |", f"Public Key : {pk}",
                 "[AUTH] Handshake failed. Closing connection."):
        mon.feed_line(line)
    text = json.dumps([e.to_dict() for e in bus.recent(phase=Phase.BOARD)]) + json.dumps(list(mon.lines))
    for s in (SSID, PASSWORD, secret[:16], pk[:16]):
        assert s not in text
    events = bus.recent(phase=Phase.BOARD)
    assert all(e.device == "esp32-01" for e in events) and events[-1].level.value == "warning"
    assert mon.observation.public_key == bytes.fromhex(pk)               # kept internally for provisioning


def test_write_line_types_into_the_board_and_echoes_it():
    class FakeSerial:
        is_open = True
        def __init__(self): self.written = b""
        def write(self, data): self.written += data
        def flush(self): pass

    class Alive:
        def is_alive(self): return True

    m = PortMonitor("/dev/cu.test", EventBus(), lambda s: s)
    with pytest.raises(OSError):
        m.write_line("hello")                      # terminal not open
    m._serial, m._thread = FakeSerial(), Alive()
    m.write_line("Temperature is 24 C")
    assert m._serial.written == b"Temperature is 24 C\n"
    assert list(m.lines)[-1]["text"] == "> Temperature is 24 C" and list(m.lines)[-1]["typed"]


def test_device_id_is_learned_from_the_gateways_reply_if_the_boot_lines_were_missed():
    obs = BoardObservation("/dev/cu.test")
    observe(obs, '     decrypted  : "SERVER_ACK_FOR_esp32-03: hello"')
    assert obs.device_id == "esp32-03"
    observe(obs, "Device ID         : esp32-07")          # the board's own line wins
    observe(obs, '     decrypted  : "SERVER_ACK_FOR_esp32-03: hello"')
    assert obs.device_id == "esp32-07"
