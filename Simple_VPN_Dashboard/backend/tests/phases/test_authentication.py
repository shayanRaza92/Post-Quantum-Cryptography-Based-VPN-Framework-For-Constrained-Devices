"""Phase 1, authentication: allowlist rules of the original DeviceAllowlist, signatures, events."""
import json
import os
import time

import pytest

from vpn.core.events import Level, Phase, Status
from vpn.core.fingerprint import fingerprint
from vpn.phases.authentication import Authenticator, DeviceAllowlist
from tests.phases.conftest import assert_no_secret_in_events


@pytest.fixture
def ed25519(registry):
    return registry.authentication("ed25519")


def write(path, data):
    path.write_text(json.dumps(data))
    st = path.stat()                                    # force a new mtime even within one clock tick
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))


def test_allowlist_rules(tmp_path, ed25519, bus):
    keys = [ed25519.identity_from_seed(bytes([i]) * 32).public_key for i in range(3)]
    p = tmp_path / "authorized_devices.json"
    write(p, {"_comment": "skipped", "esp32-01": keys[0].hex(), "esp32-02": " " + keys[1].hex().upper() + " ",
              "short": keys[2].hex()[:-2], "nothex": "zz" * 32})
    al = DeviceAllowlist(p, ed25519, bus)
    assert al.load() == {"esp32-01": keys[0], "esp32-02": keys[1]}
    assert al.public_key("esp32-01") == keys[0] and al.public_key("missing") is None
    warnings = [e.message for e in bus.recent(phase=Phase.AUTHENTICATION, min_level=Level.WARNING)]
    assert any("'short'" in m for m in warnings) and any("'nothex'" in m for m in warnings)


def test_allowlist_reloads_on_change_and_keeps_last_good_copy(tmp_path, ed25519, bus):
    k1, k2 = (ed25519.identity_from_seed(bytes([i]) * 32).public_key for i in (1, 2))
    p = tmp_path / "a.json"
    write(p, {"esp32-01": k1.hex()})
    al = DeviceAllowlist(p, ed25519, bus)
    assert al.public_key("esp32-01") == k1
    write(p, {"esp32-01": k2.hex()})
    assert al.public_key("esp32-01") == k2                 # re-read after the change
    p.write_text('{"esp32-01": broken')
    os.utime(p, ns=(time.time_ns(), time.time_ns() + 5_000_000))
    assert al.public_key("esp32-01") == k2                 # broken file: last good copy kept
    al.load()
    errors = bus.recent(phase=Phase.AUTHENTICATION, min_level=Level.ERROR)
    assert len(errors) == 1                                # each broken version reported once
    assert DeviceAllowlist(tmp_path / "missing.json", ed25519).load() == {}


def test_block_list_and_duplicate_keys(tmp_path, ed25519):
    k = ed25519.identity_from_seed(bytes(32)).public_key
    other = ed25519.identity_from_seed(bytes([9]) * 32).public_key
    p = tmp_path / "a.json"
    write(p, {"esp32-01": other.hex(), "esp32-03": k.hex(), "esp32-04": k.hex()})
    blocked = {"esp32-01"}
    al = DeviceAllowlist(p, ed25519, is_blocked=lambda d: d in blocked)
    assert al.public_key("esp32-01") is None and al.is_blocked("esp32-01")
    assert al.duplicate_keys() == [["esp32-03", "esp32-04"]]
    blocked.clear()
    assert al.public_key("esp32-01") == other


@pytest.mark.parametrize("suite", ["classical", "mlkem512"])
def test_authenticator_signs_and_verifies(tmp_path, registry, make_ctx, bus, suite):
    alg_id = "ed25519"
    alg = registry.authentication(alg_id)
    gw, dev = alg.identity_from_seed(os.urandom(32)), alg.identity_from_seed(os.urandom(32))
    p = tmp_path / "a.json"
    write(p, {"esp32-01": dev.public_key.hex()})
    auth = Authenticator(alg, gw, DeviceAllowlist(p, alg, bus))
    ctx = make_ctx(suite, device="esp32-01")
    digest = os.urandom(32)

    key = auth.lookup(ctx, "esp32-01")
    assert key == dev.public_key and auth.lookup(ctx, "esp32-99") is None
    sig = auth.sign(ctx, digest)
    assert alg.verify(gw.public_key, digest, sig)
    assert auth.verify_device(ctx, key, digest, dev.sign(digest)) is True
    assert auth.verify_device(ctx, key, digest, sig) is False           # gateway's signature, not the device's
    evs = bus.recent(phase=Phase.AUTHENTICATION)
    assert [e.status for e in evs] == [Status.OK, Status.FAIL, Status.OK, Status.OK, Status.FAIL]
    assert evs[0].details["public_key_fingerprint"] == fingerprint(dev.public_key)
    assert_no_secret_in_events(bus, digest, gw.public_key, dev.public_key, sig)

