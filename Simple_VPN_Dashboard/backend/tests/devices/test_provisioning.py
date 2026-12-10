"""Allowlist writes (backup, atomic, layout kept, restore), provisioning rules, audit log, board IDs."""
import json
import os
import shutil
import stat

import pytest

WINDOWS = __import__("sys").platform == "win32"   # no Unix permission bits

from vpn.core.audit import AuditLog
from vpn.core.config import ORIGINAL_GATEWAY_DIRS
from vpn.core.events import EventBus, Phase, SecretLeakError
from vpn.core.fingerprint import fingerprint
from vpn.devices.allowlist_files import AllowlistFile, detect_layout, render
from vpn.devices.boards import BoardRegistry
from vpn.devices.provisioning import Provisioner, ProvisioningError

REAL = {k: d / "authorized_devices.json" for k, d in ORIGINAL_GATEWAY_DIRS.items()}


@pytest.fixture
def files(tmp_path):
    """Copies of the REAL allowlists (the originals are never written by tests)."""
    out = {}
    for suite, path in REAL.items():
        (tmp_path / suite).mkdir()
        copy = tmp_path / suite / "authorized_devices.json"
        shutil.copy2(path, copy)
        out[suite] = AllowlistFile(copy, suite, backup_dir=tmp_path / "backups" / suite)
    return out


@pytest.fixture
def prov(registry, files, tmp_path):
    bus = EventBus()
    return Provisioner(registry, AuditLog(bus, tmp_path / "audit.db"), files), bus


@pytest.mark.parametrize("suite", ["classical", "mlkem512"])
def test_layout_round_trip_keeps_the_real_files(suite):
    text = REAL[suite].read_bytes().decode().replace("\r\n", "\n")
    out = render(json.loads(text), detect_layout(text))
    assert json.loads(out) == json.loads(text) and list(json.loads(out)) == list(json.loads(text))
    if not any(line.strip() == "" for line in text.splitlines()[1:-1]):      # hand-edited files may have
        assert out == text                                                   # blank lines: those are dropped


def test_set_key_keeps_order_layout_and_mode(files, registry):
    f = files["classical"]
    before = f.path.read_text()
    os.chmod(f.path, 0o640)
    first = list(f.read())[0]
    key = registry.authentication("ed25519").identity_from_seed(bytes(32)).public_key
    out = f.set_key(first, key)
    after = f.path.read_text()
    assert list(json.loads(after)) == list(json.loads(before))               # same order, entry replaced in place
    assert json.loads(after)[first] == key.hex().upper()
    changed = [l for a, l in zip(before.splitlines(), after.splitlines()) if a != l]
    assert len(changed) == 1 and len(before.splitlines()) == len(after.splitlines())   # one-line diff
    assert WINDOWS or stat.S_IMODE(f.path.stat().st_mode) == 0o640
    assert out["backup"].read_text() == before
    f.set_key("esp32-99", key)
    assert list(json.loads(f.path.read_text()))[-1] == "esp32-99"
    assert not list(f.path.parent.glob(".authorized_devices.*"))             # no temp files left


def test_failed_write_leaves_the_file_intact(files, monkeypatch, registry):
    f = files["mlkem512"]
    before = f.path.read_bytes()
    monkeypatch.setattr(os, "replace", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        f.set_key("esp32-02", registry.authentication("ed25519").identity_from_seed(bytes(32)).public_key)
    assert f.path.read_bytes() == before and not list(f.path.parent.glob(".authorized_devices.*"))


def test_backups_and_restore(files, registry):
    f = files["mlkem512"]
    original = f.path.read_text()
    f.set_key("esp32-02", registry.authentication("ed25519").identity_from_seed(bytes(32)).public_key)
    (b,) = f.backups()
    assert b["devices"] == sorted(k for k in json.loads(original) if not k.startswith("_"))
    f.restore(b["name"])
    assert f.path.read_text() == original
    assert len(f.backups()) == 2                                             # the restore itself is undoable
    for bad in ("../../etc/passwd", "authorized_devices.20990101-000000-000000.json"):
        with pytest.raises(Exception):
            f.restore(bad)


def test_provisioning_rules_and_audit(prov, registry, files):
    p, bus = prov
    alg = registry.authentication("ed25519")
    new_key = alg.identity_from_seed(os.urandom(32)).public_key
    existing_id = next(k for k in files["mlkem512"].read() if not k.startswith("_"))
    existing_key = bytes.fromhex(files["mlkem512"].read()[existing_id])

    plan = p.plan("mlkem512", "esp32-42", new_key)
    assert plan.action == "add" and plan.allowed and plan.fingerprint == fingerprint(new_key)
    p.register("mlkem512", "esp32-42", new_key, actor="admin", board_mac="aa:bb:cc:dd:ee:ff")
    assert files["mlkem512"].read()["esp32-42"] == new_key.hex().upper()
    assert len(files["mlkem512"].backups()) == 1 and len(files["classical"].backups()) == 1   # BOTH backed up

    with pytest.raises(ProvisioningError, match="already registered for"):          # duplicate key refused
        p.register("mlkem512", "esp32-43", existing_key, actor="admin")
    with pytest.raises(ProvisioningError, match="confirm replacing"):
        p.register("mlkem512", "esp32-42", alg.identity_from_seed(os.urandom(32)).public_key, actor="admin")
    assert p.register("mlkem512", "esp32-42", new_key, actor="admin").action == "unchanged"
    with pytest.raises(ProvisioningError, match="not a Ed25519 public key"):
        p.plan("mlkem512", "esp32-44", b"\x00" * 31)

    entries = p.audit.entries()
    assert [e["action"] for e in entries] == ["provision", "provision"]
    assert entries[0]["actor"] == "admin" and entries[0]["device"] == "esp32-42" and entries[0]["ok"]
    assert entries[0]["details"]["fingerprint"] == fingerprint(new_key)
    assert entries[0]["details"]["board_mac"] == "aa:bb:cc:dd:ee:ff"
    assert "actor" not in entries[0]["details"] and "action" not in entries[0]["details"]
    assert entries[1]["ok"] is False and existing_id in entries[1]["message"]
    raw = p.audit.path.read_bytes().lower()
    assert new_key.hex()[:16].encode() not in raw and new_key.hex()[:16].upper().encode() not in p.audit.path.read_bytes()
    assert WINDOWS or stat.S_IMODE(p.audit.path.stat().st_mode) == 0o600
    assert len(bus.recent(phase=Phase.AUDIT)) == 2

    p.unregister("mlkem512", "esp32-42", actor="admin")
    assert "esp32-42" not in files["mlkem512"].read()


def test_status_flags_shared_keys_without_changing_them(prov, files):
    p, _ = prov
    before = files["classical"].path.read_bytes()
    status = p.status()
    shared = {d: v["classical"]["shares_key_with"] for d, v in status.items() if v.get("classical", {}).get("shares_key_with")}
    entries = files["classical"].read()
    by_value = {}
    for d, v in entries.items():
        by_value.setdefault(v.upper(), []).append(d)
    expected = {d: sorted(x for x in ids if x != d) for ids in by_value.values() if len(ids) > 1 for d in ids}
    assert shared == expected                                     # e.g. esp32-03 <-> esp32-04 in the real file
    assert files["classical"].path.read_bytes() == before


def test_audit_refuses_key_material(tmp_path):
    log = AuditLog(path=tmp_path / "a.db")
    with pytest.raises(SecretLeakError):
        log.record("admin", "x", "y", details={"key": os.urandom(32).hex()})
    assert log.entries() == []


def test_board_ids_are_fixed_per_mac(tmp_path):
    r = BoardRegistry(tmp_path / "boards.json")
    a = r.assign("AA-BB-CC-DD-EE-01", reserved={"esp32-01"})
    assert a == "esp32-02"
    assert r.assign("aa:bb:cc:dd:ee:01") == "esp32-02"                     # same board, same ID
    assert r.assign("aa:bb:cc:dd:ee:02", preferred="esp32-01") == "esp32-01"   # its own firmware's ID
    assert r.assign("aa:bb:cc:dd:ee:03", preferred="esp32-01") == "esp32-03"   # taken -> next free
    assert BoardRegistry(tmp_path / "boards.json").device_id("aa:bb:cc:dd:ee:03") == "esp32-03"
    assert r.mac_for("esp32-01") == "aa:bb:cc:dd:ee:02"
    assert WINDOWS or stat.S_IMODE((tmp_path / "boards.json").stat().st_mode) == 0o600
    with pytest.raises(ValueError):
        r.assign("not-a-mac")
    with pytest.raises(ValueError, match="another board"):
        r.reassign("aa:bb:cc:dd:ee:01", "esp32-01")
    assert r.reassign("aa:bb:cc:dd:ee:01", "esp32-07") == "esp32-07" and r.device_id("aa:bb:cc:dd:ee:01") == "esp32-07"
