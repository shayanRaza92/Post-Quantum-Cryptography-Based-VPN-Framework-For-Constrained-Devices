"""Generated config.h for the temporary sketch copy; the originals are never changed."""
import hashlib
import re

import pytest

WINDOWS = __import__("sys").platform == "win32"   # no Unix permission bits

from tests import originals
from vpn.core.config.secrets import WifiCredentials
from vpn.devices.sketch import SketchError, TemporarySketch, generate_config_h, parse_byte_array, parse_number
from vpn.devices.toolchain import SKETCH_DIRS

WIFI = WifiCredentials(ssid="TestNet", password="test-password-123")
SUITE_IDS = {"classical": 0x01, "mlkem512": 0x02}


def cfg(suite):
    return (SKETCH_DIRS[suite] / "config.h").read_text()


def make(suite, **over):
    kw = dict(suite_id=SUITE_IDS[suite], gateway_public_key=originals.pinned_gateway_public_key(suite), wifi=WIFI,
              gateway_ip="192.168.1.20", gateway_port=9000, device_id="esp32-05")
    kw.update(over)
    return generate_config_h(cfg(suite), **kw)


def const(text, name):
    return re.findall(rf'const\s+char\s*\*\s*const\s+{name}\s*=\s*"([^"]*)"', text)


@pytest.mark.parametrize("suite", ["classical", "mlkem512"])
def test_generated_config_h(suite):
    out = make(suite)
    assert const(out, "WIFI_SSID") == ["TestNet"] and const(out, "WIFI_PASSWORD") == ["test-password-123"]
    assert set(const(out, "GATEWAY_IP")) == {"192.168.1.20"} and const(out, "DEVICE_ID") == ["esp32-05"]
    assert parse_number(out, "GATEWAY_PORT") == 9000 and parse_number(out, "ALGORITHM_ID") == SUITE_IDS[suite]
    assert not re.search(r"#define\s+WIFI_AP_MODE\s+1", out) and not re.search(r"#define\s+BENCHMARK_MODE\s+1", out)
    assert parse_byte_array(out, "TRUSTED_GATEWAY_PUBLIC_KEY") == originals.pinned_gateway_public_key(suite)
    # Everything else is the user's working copy, unchanged
    strip = lambda t: re.sub(r'(WIFI_SSID|WIFI_PASSWORD|GATEWAY_IP|DEVICE_ID)\s*=\s*"[^"]*"|GATEWAY_PORT\s*=\s*\d+|'
                             r'#define\s+(WIFI_AP_MODE|BENCHMARK_MODE)\s+\d', "", t)
    assert strip(out) == strip(cfg(suite))


def test_refuses_wrong_suite_wrong_key_and_bad_values():
    with pytest.raises(SketchError, match="not suite"):
        make("classical", suite_id=0x03)
    with pytest.raises(SketchError, match="pinned gateway key"):
        make("mlkem512", gateway_public_key=b"\x00" * 32)
    with pytest.raises(SketchError, match="invalid gateway IP"):
        make("mlkem512", gateway_ip="laptop.local")
    with pytest.raises(SketchError):
        make("mlkem512", device_id='x"; evil')


@pytest.mark.parametrize("suite", ["classical", "mlkem512"])
def test_temporary_copy_is_private_and_removed(suite):
    original = hashlib.sha256((SKETCH_DIRS[suite] / "config.h").read_bytes()).hexdigest()
    with TemporarySketch(suite, suite_id=SUITE_IDS[suite], gateway_public_key=originals.pinned_gateway_public_key(suite),
                         wifi=WIFI, gateway_ip="10.0.0.2", gateway_port=9000, device_id="esp32-09") as d:
        assert d.name == "esp32_client" and (d / "esp32_client.ino").exists()
        assert WINDOWS or (d.parent.stat().st_mode & 0o777) == 0o700
        assert const((d / "config.h").read_text(), "DEVICE_ID") == ["esp32-09"]
        root = d.parent
    assert not root.exists()
    assert hashlib.sha256((SKETCH_DIRS[suite] / "config.h").read_bytes()).hexdigest() == original


@pytest.mark.parametrize("suite", ["classical", "mlkem512"])
def test_dashboard_firmware_can_turn_the_automatic_pings_off(suite):
    assert "AUTO_PING_INTERVAL_MS" not in make(suite)                 # default: the firmware's own 1.5 s
    off = make(suite, auto_ping_ms=0)
    assert re.findall(r"#define AUTO_PING_INTERVAL_MS (\d+)", off) == ["0"]
    assert off.rstrip().endswith("#endif // VPN_CONFIG_H")            # added inside the include guard
    again = generate_config_h(off, suite_id=SUITE_IDS[suite], gateway_public_key=originals.pinned_gateway_public_key(suite),
                              wifi=WIFI, gateway_ip="192.168.1.20", gateway_port=9000, device_id="esp32-05",
                              auto_ping_ms=5000)
    assert re.findall(r"#define AUTO_PING_INTERVAL_MS (\d+)", again) == ["5000"]   # replaced, not duplicated
    ino = (SKETCH_DIRS[suite] / "esp32_client.ino").read_text()
    assert "#ifndef AUTO_PING_INTERVAL_MS" in ino and "sendTypedLine()" in ino
