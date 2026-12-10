"""
Flashing order and failure handling with FAKE arduino-cli / esptool programs (no board is touched):
build -> partition check -> backup (NVS skipped) -> upload; nothing is retried; a failure before
writing leaves the board unchanged; a failure after writing offers the backup.
"""
import json
import os
import stat
import sys
import textwrap
from types import SimpleNamespace

import pytest

from tests import originals
from vpn.core.audit import AuditLog
from vpn.core.config.secrets import SecretStore, WifiCredentials
from vpn.core.events import EventBus, Phase
from vpn.devices import chip, toolchain, usb
from vpn.devices.boards import BoardRegistry
from vpn.devices.flasher import EXPECTED_PARTITIONS, Flasher, FlashError, check_partitions
from vpn.devices.manager import DeviceError, DeviceManager
from vpn.devices.provisioning import Provisioner

FAKE_CLI = r'''
import json, os, sys
log = os.environ["FAKE_LOG"]; mode = os.environ.get("FAKE_MODE", "ok")
args = sys.argv[1:]
with open(log, "a") as f: f.write(json.dumps(["cli"] + args) + "\n")
if args[0] == "compile":
    sketch = args[-1]; build = args[args.index("--build-path") + 1]
    cfg_path = os.path.join(sketch, "config.h")
    if os.path.exists(cfg_path):
        cfg = open(cfg_path).read()
        with open(log, "a") as f: f.write(json.dumps(["config", "TestNet" in cfg, "secret-pass-1" in cfg,
                                                      "#define BENCHMARK_MODE 1" in cfg]) + "\n")
    else:
        import glob
        ino = "".join(open(p).read() for p in glob.glob(os.path.join(sketch, "*.ino")))
        with open(log, "a") as f: f.write(json.dumps(["sketch", os.path.basename(sketch), "TestNet" in ino,
                                                      "secret-pass-1" in ino, os.listdir(sketch)]) + "\n")
    if mode == "compile_fail":
        print("config.h:7: error: something broke near secret-pass-1"); sys.exit(1)
    os.makedirs(build, exist_ok=True)
    layout = "nvs" if mode != "bad_partitions" else "nvz"
    open(os.path.join(build, "partitions.csv"), "w").write(
        f"# Name, Type, SubType, Offset, Size\n{layout}, data, nvs, 0x9000, 0x5000,\n"
        "otadata, data, ota, 0xe000, 0x2000,\napp0, app, ota_0, 0x10000, 0x140000,\n")
    open(os.path.join(build, "esp32_client.ino.bin"), "wb").write(b"\0" * 1000)
    print("Sketch uses 1000 bytes")
elif args[0] == "upload":
    if mode == "upload_fail_before":
        print("A fatal error occurred: Failed to connect to ESP32"); sys.exit(2)
    print("Writing at 0x00010000 [=====>    ]  50.0% 500/1000 bytes...")
    if mode == "upload_fail_after":
        print("A fatal error occurred: serial port lost"); sys.exit(2)
    print("Writing at 0x00010400 [==========] 100.0% 1000/1000 bytes...")
    print("Hard resetting via RTS pin...")
'''

FAKE_ESPTOOL = r'''
import json, os, sys
log = os.environ["FAKE_LOG"]; mode = os.environ.get("FAKE_MODE", "ok")
args = sys.argv[1:]
with open(log, "a") as f: f.write(json.dumps(["esptool"] + args) + "\n")
if "read-mac" in args:
    print("Chip type:          ESP32-D0WD-V3 (revision v3.1)"); print("MAC: 24:6f:28:aa:bb:cc")
elif "read-flash" in args:
    if mode == "backup_fail":
        print("A fatal error occurred: Failed to connect"); sys.exit(2)
    i = args.index("read-flash"); size = int(args[i + 2], 16)
    open(args[i + 3], "wb").write(b"\xff" * size); print("Read 100 %")
elif "write-flash" in args:
    print("Writing at 0x00000000... (100 %)")
'''


@pytest.fixture
def fake_tools(tmp_path, monkeypatch):
    if sys.platform == "win32":
        pytest.skip("the fake arduino-cli / esptool are #! scripts, which Windows cannot run")
    for name, code in (("arduino-cli", FAKE_CLI), ("esptool", FAKE_ESPTOOL)):
        p = tmp_path / name
        p.write_text(f"#!{sys.executable}\n" + textwrap.dedent(code))
        p.chmod(0o755)
    monkeypatch.setenv("VPN_ARDUINO_CLI", str(tmp_path / "arduino-cli"))
    monkeypatch.setenv("VPN_ESPTOOL", str(tmp_path / "esptool"))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "calls.log"))
    toolchain.arduino_cli.cache_clear()
    toolchain.esptool.cache_clear()
    yield SimpleNamespace(log=tmp_path / "calls.log", mode=lambda m: monkeypatch.setenv("FAKE_MODE", m))
    toolchain.arduino_cli.cache_clear()
    toolchain.esptool.cache_clear()


def calls(log):
    return [json.loads(l) for l in log.read_text().splitlines()] if log.exists() else []


def run_flash(tmp_path, suite="mlkem512"):
    events = []
    f = Flasher(tmp_path / "fw-backups")
    res = f.flash(port="/dev/cu.fake", mac="24:6f:28:aa:bb:cc", suite_key=suite, device_id="esp32-01",
                  wifi=WifiCredentials(ssid="TestNet", password="secret-pass-1"), gateway_ip="192.168.1.2",
                  gateway_port=9000, suite_id={"classical": 1, "mlkem512": 2}[suite],
                  gateway_public_key=originals.pinned_gateway_public_key(suite),
                  mask=lambda t: t.replace("secret-pass-1", "***"), progress=lambda *a: events.append(a))
    return res, events, f


def test_successful_flash_order(fake_tools, tmp_path):
    res, events, f = run_flash(tmp_path)
    assert res.ok and res.stage == "done" and res.board_modified and res.backup
    seq = [(c[0], c[1]) if c[0] == "cli" else (c[0], next(a for a in c if a in ("read-flash", "read-mac", "write-flash")))
           for c in calls(fake_tools.log) if c[0] != "config"]
    assert seq == [("cli", "compile"), ("esptool", "read-flash"), ("esptool", "read-flash"), ("cli", "upload")]
    reads = [c for c in calls(fake_tools.log) if "read-flash" in c]
    regions = [(int(c[c.index("read-flash") + 1], 16), int(c[c.index("read-flash") + 2], 16)) for c in reads]
    assert regions == chip.BACKUP_REGIONS
    assert all(not (o < 0xE000 and o + s > 0x9000) for o, s in regions)        # NVS never read
    assert ["config", True, True, False] in calls(fake_tools.log)                      # temp copy had the generated values
    assert f.backups_for("24:6f:28:aa:bb:cc") == [res.backup]
    (up,) = [c for c in calls(fake_tools.log) if c[:2] == ["cli", "upload"]]
    assert up[up.index("--board-options") + 1] == "UploadSpeed=115200"
    assert all(c[c.index("--baud") + 1] == "115200" for c in reads)
    assert any(e[0] == "upload" and e[1] == 100.0 for e in events)
    assert not [p for p in tmp_path.iterdir() if p.name.startswith("vpn-")]    # temp dirs removed


@pytest.mark.parametrize("mode,stage,modified,uploaded", [
    ("compile_fail", "build", False, False),
    ("bad_partitions", "check", False, False),
    ("backup_fail", "backup", False, False),
    ("upload_fail_before", "upload", False, True),
    ("upload_fail_after", "upload", True, True),
])
def test_failures_are_reported_once_and_never_retried(fake_tools, tmp_path, mode, stage, modified, uploaded):
    fake_tools.mode(mode)
    res, events, f = run_flash(tmp_path)
    assert not res.ok and res.stage == stage and res.board_modified is modified and res.error
    c = calls(fake_tools.log)
    assert sum(1 for x in c if x[:2] == ["cli", "compile"]) == 1
    assert sum(1 for x in c if x[:2] == ["cli", "upload"]) == (1 if uploaded else 0)
    assert not any("write-flash" in x for x in c)                     # no automatic restore either
    assert "secret-pass-1" not in json.dumps(res.to_dict()) + json.dumps(events)
    if mode in ("upload_fail_before", "upload_fail_after", "backup_fail"):
        assert "A fatal error occurred" in res.error                   # the real cause, not the last line
    if modified:
        assert "restored from the backup" in res.error and f.backups_for("24:6f:28:aa:bb:cc")
    elif stage != "upload":
        assert "not" in res.error                                       # "board not touched/changed"


def test_restore_writes_the_backup_regions(fake_tools, tmp_path):
    fake_tools.mode("upload_fail_after")
    res, _, f = run_flash(tmp_path)
    out = f.restore("/dev/cu.fake", "24:6f:28:aa:bb:cc", res.backup, lambda t: t, lambda *a: None)
    assert out.ok
    (w,) = [c for c in calls(fake_tools.log) if "write-flash" in c]
    assert [w[i] for i in range(w.index("write-flash") + 1, len(w), 2)] == ["0x0", "0xe000"]
    assert not f.restore("/dev/cu.fake", "24:6f:28:aa:bb:cc", "../x", lambda t: t, lambda *a: None).ok


def test_partition_check(tmp_path):
    (tmp_path / "partitions.csv").write_text("nvs, data, nvs, 0x9000, 0x6000,\n")
    with pytest.raises(FlashError, match="unexpected partition layout"):
        check_partitions(tmp_path)


def test_chip_parsing():
    info = chip.parse_chip_info("esptool v5.3.1\nChip type:          ESP32-D0WD-V3 (revision v3.1)\nMAC: 24:6F:28:AA:BB:CC\n")
    assert info.mac == "24:6f:28:aa:bb:cc" and info.chip == "ESP32-D0WD-V3"
    assert chip.parse_chip_info("Chip is ESP32-D0WDQ6 (revision 1)\nMAC: 01:02:03:04:05:06").chip == "ESP32-D0WDQ6"
    assert chip.percent("Writing at 0x00010000 [==>  ]  12.5% 1/8") == 12.5
    assert chip.percent("Writing at 0x00010000... (37 %)") == 37.0 and chip.percent("Hard resetting") is None
    with pytest.raises(chip.ChipError):
        chip.parse_chip_info("A fatal error occurred")


def test_usb_scan_filters_bridges():
    P = lambda dev, vid, pid: SimpleNamespace(device=dev, vid=vid, pid=pid, serial_number=None, location="1-1",
                                              description="x")
    found = usb.scan([P("/dev/cu.usbserial-110", 0x1A86, 0x7523), P("/dev/tty.usbserial-110", 0x1A86, 0x7523),
                      P("/dev/cu.Bluetooth", None, None), P("/dev/cu.SLAB_USBtoUART", 0x10C4, 0xEA60),
                      P("/dev/cu.usbmodem1", 0x303A, 0x1001), P("/dev/cu.mouse", 0x046D, 0xC077)])
    assert [(u.port, u.bridge) for u in found] == [("/dev/cu.SLAB_USBtoUART", "Silicon Labs CP210x"),
                                                    ("/dev/cu.usbmodem1", "Espressif native USB"),
                                                    ("/dev/cu.usbserial-110", "WCH CH340")]


# ------------------------------------------------------------------ the manager workflow
@pytest.fixture
def manager(tmp_path, registry, fake_tools, data_dir):
    bus = EventBus()
    port = usb.UsbPort("/dev/cu.fake", 0x1A86, 0x7523, "WCH CH340", None, "1-1", "USB2.0-Serial")
    secrets = SecretStore(tmp_path / "secrets.json")
    audit = AuditLog(bus, tmp_path / "audit.db")
    prov = Provisioner(registry, audit, files={})
    prov.status = lambda: {"esp32-01": {}}
    m = DeviceManager(bus, registry=registry, secret_store=secrets, audit=audit,
                      boards=BoardRegistry(tmp_path / "boards.json"), provisioner=prov,
                      gateway_ip=lambda: "192.168.1.2", flasher=Flasher(tmp_path / "fw"), scanner=lambda: [port],
                      mac_reader=lambda p: chip.ChipInfo("24:6f:28:aa:bb:cc", "ESP32-D0WD-V3"))
    m.identify_listen_s = 0
    m.hub.start = lambda *a, **k: m.hub.monitor(a[0])           # no real serial port in tests
    yield m, bus, secrets, audit


def test_manager_flow_requires_identify_wifi_and_a_fresh_plan(manager):
    m, bus, secrets, audit = manager
    with pytest.raises(DeviceError, match="identify"):
        m.plan_flash("/dev/cu.fake", "mlkem512")
    ident = m.identify("/dev/cu.fake")
    assert ident == {"port": "/dev/cu.fake", "mac": "24:6f:28:aa:bb:cc", "chip": "ESP32-D0WD-V3",
                     "device_id": "esp32-02"}                       # esp32-01 is reserved (already in an allowlist)
    with pytest.raises(DeviceError, match="Wi-Fi"):
        m.plan_flash("/dev/cu.fake", "mlkem512")
    secrets.set_wifi("TestNet", "secret-pass-1")
    plan = m.plan_flash("/dev/cu.fake", "mlkem512")
    assert (plan.port, plan.mac, plan.device_id, plan.suite, plan.gateway_ip) == \
           ("/dev/cu.fake", "24:6f:28:aa:bb:cc", "esp32-02", "mlkem512", "192.168.1.2")
    assert "TestNet" not in json.dumps(plan.to_dict())
    result = m.flash(plan.token, actor="admin")
    assert result.ok
    with pytest.raises(DeviceError, match="already used"):
        m.flash(plan.token, actor="admin")                           # one confirmation = one flash
    actions = [e["action"] for e in audit.entries()]
    assert actions == ["flash", "flash_result"]
    assert m.scan()[0]["device_id"] == "esp32-02" and m.jobs["/dev/cu.fake"]["stage"] == "done"
    text = json.dumps([e.to_dict() for e in bus.recent(limit=1000)])
    assert "TestNet" not in text and "secret-pass-1" not in text


def test_manager_reports_a_failed_flash(manager, fake_tools):
    m, bus, secrets, audit = manager
    secrets.set_wifi("TestNet", "secret-pass-1")
    m.identify("/dev/cu.fake")
    fake_tools.mode("upload_fail_after")
    result = m.flash(m.plan_flash("/dev/cu.fake", "classical").token, actor="admin")
    assert not result.ok and result.board_modified
    last = audit.entries()[-1]
    assert last["ok"] is False and last["details"]["board_modified"] is True and last["details"]["backup"]
    err = [e for e in bus.recent(phase=Phase.DEVICES) if e.level.value == "error"]
    assert len(err) == 1 and "flash failed at 'upload'" in err[0].message and err[0].raw
    assert m.restore_firmware("/dev/cu.fake", result.backup, actor="admin").ok


# ------------------------------------------------------------------ several boards (simulated)
@pytest.fixture
def three_boards(tmp_path, registry, fake_tools, data_dir):
    bus = EventBus()
    ports = [usb.UsbPort(f"/dev/cu.fake{i}", 0x1A86, 0x7523, "WCH CH340", None, f"1-{i}", "x") for i in (1, 2, 3)]
    macs = {f"/dev/cu.fake{i}": f"24:6f:28:aa:bb:0{i}" for i in (1, 2, 3)}
    secrets = SecretStore(tmp_path / "secrets.json")
    secrets.set_wifi("TestNet", "secret-pass-1")
    audit = AuditLog(bus, tmp_path / "audit.db")
    prov = Provisioner(registry, audit, files={})
    prov.status = lambda: {}
    m = DeviceManager(bus, registry=registry, secret_store=secrets, audit=audit,
                      boards=BoardRegistry(tmp_path / "boards.json"), provisioner=prov,
                      gateway_ip=lambda: "192.168.1.2", flasher=Flasher(tmp_path / "fw"), scanner=lambda: ports,
                      mac_reader=lambda p: chip.ChipInfo(macs[p], "ESP32-D0WD"))
    m.identify_listen_s = 0
    m.hub.start = lambda *a, **k: m.hub.monitor(a[0])
    return m, audit


def test_plan_all_lists_unidentified_boards(three_boards):
    m, _ = three_boards
    m.identify("/dev/cu.fake1")
    m.identify("/dev/cu.fake3")
    plan = m.plan_flash_all("mlkem512")
    assert [p.device_id for p in plan["plans"]] == ["esp32-01", "esp32-02"]
    assert plan["unidentified"] == ["/dev/cu.fake2"]


def test_batch_flashes_every_board_with_its_own_id(three_boards, fake_tools):
    m, audit = three_boards
    for i in (1, 2, 3):
        m.identify(f"/dev/cu.fake{i}")
    plans = m.plan_flash_all("classical")["plans"]
    out = m.flash_batch([p.token for p in plans], actor="admin")
    assert [(o["device_id"], o["status"]) for o in out] == [("esp32-01", "ok"), ("esp32-02", "ok"), ("esp32-03", "ok")]
    configs = [c for c in calls(fake_tools.log) if c[0] == "config"]
    assert len(configs) == 3                                       # one build per board (its own DEVICE_ID)
    assert [e["action"] for e in audit.entries()] == ["flash", "flash_result"] * 3


def test_batch_stops_at_the_first_failure(three_boards, fake_tools):
    m, audit = three_boards
    for i in (1, 2, 3):
        m.identify(f"/dev/cu.fake{i}")
    plans = m.plan_flash_all("mlkem512")["plans"]
    fake_tools.mode("upload_fail_before")
    out = m.flash_batch([p.token for p in plans], actor="admin")
    assert [o["status"] for o in out] == ["failed", "skipped", "skipped"]
    assert sum(1 for c in calls(fake_tools.log) if c[:2] == ["cli", "upload"]) == 1   # boards 2, 3 untouched
    with pytest.raises(DeviceError):                                                  # their plans are void
        m.flash(plans[1].token, actor="admin")
