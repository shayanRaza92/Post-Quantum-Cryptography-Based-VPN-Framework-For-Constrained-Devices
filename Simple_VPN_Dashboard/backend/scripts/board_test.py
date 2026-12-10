#!/usr/bin/env python3
"""
One-board test of the device workflow before the API and pages exist (step 4). Uses exactly the
modules the dashboard will use. Nothing here flashes or provisions without the confirmation values
(MAC, device ID, suite, key fingerprint) being passed back explicitly.

  scan                                     USB ports with ESP32 bridges
  identify PORT                            read the MAC (board restarts, nothing written), assign the ID
  flash PORT SUITE --mac M --id D          build from a temporary copy and flash (asks nothing itself)
  watch PORT SUITE [--timeout S]           show the board's (masked) output until it prints its key
  provision SUITE ID --fingerprint F       register the key seen by 'watch' (both allowlists backed up)
  session PORT SUITE [--seconds S]         run the gateway and the serial monitor, report the session
Wi-Fi: set-wifi reads the name and password from stdin (two lines); they are stored locally only.
"""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vpn.core.audit import AuditLog                              # noqa: E402
from vpn.core.config import data_dir                             # noqa: E402
from vpn.core.config.secrets import SecretStore                  # noqa: E402
from vpn.core.events import EventBus, Phase                      # noqa: E402
from vpn.core.fingerprint import fingerprint                     # noqa: E402
from vpn.devices.manager import DeviceManager                    # noqa: E402

ACTOR = "admin (step-4 one-board test)"
OBSERVED = data_dir() / "observed_keys.json"                     # public keys seen on serial (not secret)


def manager(bus):
    return DeviceManager(bus, audit=AuditLog(bus))


def print_board_lines(bus, after=0):
    for e in bus.recent(limit=100000, phase=Phase.BOARD, after_id=after):
        print(f"  [board] {e.message}")
    return bus.last_id


def cmd_scan(a):
    for p in manager(EventBus()).scan():
        print(json.dumps({k: p[k] for k in ("port", "bridge", "vid", "pid", "serial_number", "location")}))


def cmd_identify(a):
    print(json.dumps(manager(EventBus()).identify(a.port)))


def cmd_set_wifi(a):
    ssid = sys.stdin.readline().rstrip("\n")
    password = sys.stdin.readline().rstrip("\n")
    SecretStore().set_wifi(ssid, password)
    print(json.dumps(SecretStore().masked()))


def cmd_flash(a):
    bus = EventBus()
    m = manager(bus)
    ident = m.identify(a.port)
    if (ident["mac"], ident["device_id"]) != (a.mac.lower(), a.id):
        sys.exit(f"REFUSED: the board on {a.port} is {ident['mac']} / {ident['device_id']}, not the confirmed one")
    plan = m.plan_flash(a.port, a.suite)
    print("plan:", json.dumps(plan.to_dict()))
    last = {"stage": None, "pct": -10}

    def progress(job):
        pct = job.get("percent")
        if job["stage"] != last["stage"] or (pct is not None and pct - last["pct"] >= 10):
            print(f"  {job['stage']:7} {'' if pct is None else f'{pct:5.1f}%'}  {job['message'][:110]}", flush=True)
            last.update(stage=job["stage"], pct=pct if pct is not None else -10)
    result = m.flash(plan.token, ACTOR, progress)
    print("result:", json.dumps(result.to_dict(), indent=1))
    m.hub.stop_all()
    sys.exit(0 if result.ok else 1)


def cmd_watch(a):
    bus = EventBus()
    m = manager(bus)
    mon = m.hub.start(a.port)
    since, end, cursor = time.time() - 3600, time.monotonic() + a.timeout, 0
    obs = None
    while time.monotonic() < end:
        cursor = print_board_lines(bus, cursor)
        o = mon.observation
        if o.public_key and o.key_suite == a.suite:
            obs = o
            break
        time.sleep(0.3)
    print_board_lines(bus, cursor)
    m.hub.stop_all()
    if not obs:
        sys.exit(f"no {a.suite} public key seen within {a.timeout:.0f} s")
    data = json.loads(OBSERVED.read_text()) if OBSERVED.exists() else {}
    data.setdefault(a.suite, {})[obs.device_id] = {"public_key": obs.public_key.hex(), "port": a.port,
                                                   "ip": obs.ip, "seen": time.time()}
    OBSERVED.parent.mkdir(parents=True, exist_ok=True)
    OBSERVED.write_text(json.dumps(data, indent=1))
    plan = m.provisioner.plan(a.suite, obs.device_id, obs.public_key)
    print("observed:", json.dumps({"device_id": obs.device_id, "ip": obs.ip, "firmware": obs.firmware,
                                   "fingerprint": fingerprint(obs.public_key)}))
    print("provisioning plan:", json.dumps(plan.to_dict()))


def cmd_provision(a):
    bus = EventBus()
    m = manager(bus)
    key = bytes.fromhex(json.loads(OBSERVED.read_text())[a.suite][a.id]["public_key"])
    if fingerprint(key) != a.fingerprint:
        sys.exit("REFUSED: the confirmed fingerprint does not match the observed key")
    plan = m.provision(a.suite, a.id, key, ACTOR, replace=a.replace)
    print("done:", json.dumps(plan.to_dict()))
    print("audit:", json.dumps(m.audit.entries(1)[-1]))


def cmd_session(a):
    from vpn.gateway import Gateway
    bus = EventBus()
    m = manager(bus)
    gw = Gateway(a.suite, bus)
    gw.start()
    m.hub.start(a.port)
    cursor, end = 0, time.monotonic() + a.seconds
    try:
        while time.monotonic() < end:
            for e in bus.recent(limit=100000, after_id=cursor):
                if e.phase is Phase.BOARD or e.level.value != "debug" or e.phase is Phase.DATA_TUNNEL:
                    extra = f"  ({e.bytes} B)" if e.bytes else ""
                    extra += f"  {e.duration_ms:.2f} ms" if e.duration_ms is not None else ""
                    print(f"  [{e.phase.value}] {e.device or '-'}: {e.message}{extra}", flush=True)
            cursor = bus.last_id
            time.sleep(0.3)
        print("sessions:", json.dumps(gw.session_list(), indent=1))
    finally:
        m.hub.stop_all()
        gw.stop()


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scan").set_defaults(fn=cmd_scan)
    s = sub.add_parser("identify"); s.add_argument("port"); s.set_defaults(fn=cmd_identify)
    sub.add_parser("set-wifi").set_defaults(fn=cmd_set_wifi)
    s = sub.add_parser("flash"); s.add_argument("port"); s.add_argument("suite", choices=["classical", "mlkem512"])
    s.add_argument("--mac", required=True); s.add_argument("--id", required=True); s.set_defaults(fn=cmd_flash)
    s = sub.add_parser("watch"); s.add_argument("port"); s.add_argument("suite", choices=["classical", "mlkem512"])
    s.add_argument("--timeout", type=float, default=90); s.set_defaults(fn=cmd_watch)
    s = sub.add_parser("provision"); s.add_argument("suite", choices=["classical", "mlkem512"]); s.add_argument("id")
    s.add_argument("--fingerprint", required=True); s.add_argument("--replace", action="store_true")
    s.set_defaults(fn=cmd_provision)
    s = sub.add_parser("session"); s.add_argument("port"); s.add_argument("suite", choices=["classical", "mlkem512"])
    s.add_argument("--seconds", type=float, default=60); s.set_defaults(fn=cmd_session)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
