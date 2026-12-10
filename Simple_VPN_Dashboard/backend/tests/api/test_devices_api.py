"""Connected devices end to end: a test device connects to the API's gateway; the devices list shows the
session (no secrets); disconnect, block and unblock; allowlist backups and restore; session details."""
import json
import os
import time

import pytest

from tests.api.conftest import assert_no_secrets, login
from tests.device import Rejected, TestDevice


def wait_for(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


@pytest.fixture
def env(make_api, registry):
    seeds = {"esp32-01": os.urandom(32), "esp32-02": os.urandom(32)}
    alg = registry.authentication("ed25519")
    keys = {d: alg.identity_from_seed(s).public_key for d, s in seeds.items()}
    shared = alg.identity_from_seed(bytes(32)).public_key
    c = login(make_api(device_keys={"mlkem512": keys,
                                    "classical": {**keys, "esp32-03": shared, "esp32-04": shared}}))
    gw_pk = c.state.gateway.gateway.authenticator.gateway_public_key

    def device(d):
        return TestDevice(registry, "classical", d, gw_pk, seed=seeds[d])
    return c, device


def test_device_list_disconnect_block(env):
    c, device = env
    dev = device("esp32-01").connect(c.state.gateway.gateway.port)
    assert dev.send("PING #1") == "SERVER_ACK_FOR_esp32-01: PING #1"
    assert wait_for(lambda: any(d["online"] for d in c.get("/api/devices").json()["devices"]))
    data = c.get("/api/devices").json()
    row = next(d for d in data["devices"] if d["device_id"] == "esp32-01")
    assert row["online"] and row["ip"] == "127.0.0.1" and row["spi"].startswith("0x") and row["suite"] == "classical"
    assert row["bytes_in"] > 82 and row["processing_ms_last"] > 0 and row["registered"]["classical"].startswith("SHA256:")
    assert row["registered"]["mlkem512"] == row["registered"]["classical"]              # one key, both modes
    assert data["shared_key_groups"] == [["esp32-03", "esp32-04"]]                    # flagged, not changed
    session = c.get(f"/api/sessions/{row['session_id']}").json()
    assert session["live"]["device"] == "esp32-01" and len(session["events"]) >= 8
    assert c.get("/api/sessions/nope").status_code == 404
    recent = c.get("/api/sessions").json()["sessions"]
    assert recent[0]["session_id"] == row["session_id"] and recent[0]["live"] and recent[0]["authenticated"]
    assert recent[0]["device"] == "esp32-01" and recent[0]["ip"] == "127.0.0.1"

    assert c.post("/api/devices/esp32-01/disconnect").status_code == 200
    assert dev.closed_by_peer()
    assert wait_for(lambda: c.post("/api/devices/esp32-01/disconnect").status_code == 404)   # gone once unregistered
    assert c.post("/api/devices/esp32-02/block", json={"reason": "lost"}).json()["tunnel_closed"] is False
    with pytest.raises(Rejected):
        device("esp32-02").connect(c.state.gateway.gateway.port)
    assert next(d for d in c.get("/api/devices").json()["devices"] if d["device_id"] == "esp32-02")["blocked"]
    assert c.post("/api/devices/esp32-02/unblock").status_code == 200
    device("esp32-02").connect(c.state.gateway.gateway.port).close()
    actions = [e["action"] for e in c.state.audit.entries()]
    assert actions[-3:] == ["disconnect", "block", "unblock"]
    block_entry = c.state.audit.entries(action="block")[0]
    assert block_entry["details"]["fingerprints"]["classical"].startswith("SHA256:")
    assert_no_secrets(c, dev.k_session, dev.tunnel.sa.k_c2s, c.seed)


def test_traffic_shows_each_message_readable_and_encrypted(env):
    c, device = env
    dev = device("esp32-01").connect(c.state.gateway.gateway.port)
    dev.send("[esp32-01] STATUS_PING #7")
    assert wait_for(lambda: len(c.get("/api/traffic").json()["items"]) >= 2)
    up, down = c.get("/api/traffic").json()["items"][-2:]
    assert (up["direction"], down["direction"]) == ("to_gateway", "to_device")
    assert up["kind"] == down["kind"] == "heartbeat"                                 # the automatic ping
    assert up["plaintext"] == "[esp32-01] STATUS_PING #7" and up["plaintext_bytes"] == 25
    assert down["plaintext"] == "SERVER_ACK_FOR_esp32-01: [esp32-01] STATUS_PING #7"
    assert up["encrypted_bytes"] == 25 + 27                                          # 27 B VPN overhead per frame
    wire = bytes.fromhex(up["encrypted"].replace(" …", "").replace(" ", ""))
    assert b"STATUS_PING" not in wire and up["device"] == "esp32-01" and up["suite"] == "classical"
    assert c.get("/api/traffic?device=esp32-02").json()["items"] == []
    after = c.get(f"/api/traffic?after={down['id']}").json()
    assert after["items"] == [] and after["latest_id"] == down["id"]
    dev.close()
    assert_no_secrets(c, dev.k_session, dev.tunnel.sa.k_c2s, c.seed)


def test_typed_messages_both_ways_through_the_tunnel(env):
    c, device = env
    # nobody connected: refused
    assert c.post("/api/traffic/send", json={"device": "esp32-01", "text": "hello"}).status_code == 409
    dev = device("esp32-01").connect(c.state.gateway.gateway.port)
    assert dev.send("[esp32-01] STATUS_PING #1").startswith("SERVER_ACK_FOR_esp32-01")
    for bad in ("", "   ", "two\nlines", "x" * 201):
        assert c.post("/api/traffic/send", json={"device": "esp32-01", "text": bad}).status_code == 400, bad
    # dashboard -> board: delivered right after the next ACK, encrypted in the tunnel
    r = c.post("/api/traffic/send", json={"device": "esp32-01", "text": "Hello board, open valve 3"})
    assert r.status_code == 200 and r.json()["queued"] == 1
    assert dev.send("[esp32-01] STATUS_PING #2") == "SERVER_ACK_FOR_esp32-01: [esp32-01] STATUS_PING #2"
    assert dev.receive() == "Hello board, open valve 3"
    # no ping needed: the gateway pushes a queued message on its own
    assert c.post("/api/traffic/send", json={"device": "esp32-01", "text": "Are you there?"}).status_code == 200
    assert dev.receive() == "Are you there?"
    # board -> dashboard: a typed line (what the firmware sends after reading its serial input)
    assert dev.send("Temperature is 24 C") == "SERVER_ACK_FOR_esp32-01: Temperature is 24 C"
    assert wait_for(lambda: c.get("/api/traffic").json()["items"][-1]["kind"] == "reply")
    items = c.get("/api/traffic").json()["items"]
    sent = next(i for i in items if i["kind"] == "dashboard")
    assert sent["direction"] == "to_device" and sent["plaintext"] == "Hello board, open valve 3"
    assert sent["encrypted_bytes"] == len("Hello board, open valve 3") + 27          # same 27 B overhead
    assert b"valve" not in bytes.fromhex(sent["encrypted"].replace(" …", "").replace(" ", ""))
    typed = [i for i in items if i["kind"] == "message"]
    assert [i["plaintext"] for i in typed] == ["Temperature is 24 C"] and typed[0]["direction"] == "to_gateway"
    events = [e["message"] for e in c.get("/api/events?limit=200").json()["events"]]
    assert any(m.startswith("Dashboard message delivered to esp32-01") for m in events)
    assert any(m.startswith("Message from esp32-01") for m in events)
    assert not any("valve" in m or "Temperature" in m for m in events)              # texts stay out of the log
    assert [e["action"] for e in c.state.audit.entries()][-1] == "send_message"
    # serial write needs an open board terminal
    assert c.post("/api/boards/serial/write", json={"port": "/dev/cu.none", "text": "hi"}).status_code == 409
    dev.close()
    assert_no_secrets(c, dev.k_session, dev.tunnel.sa.k_c2s, c.seed)


def test_register_board_key_in_both_allowlists_needs_a_seen_key(env):
    c, _ = env
    assert c.post("/api/boards/register/plan", json={"port": "/dev/cu.none"}).status_code == 409
    assert c.post("/api/boards/register", json={"port": "/dev/cu.none", "fingerprint": "x"}).status_code == 409


def test_allowlists_backup_restore_and_unregister(env):
    c, _ = env
    data = c.get("/api/allowlists").json()
    assert [d["device_id"] for d in data["mlkem512"]["devices"]] == ["esp32-01", "esp32-02"]
    assert c.delete("/api/allowlists/mlkem512/esp32-02").status_code == 200
    assert [d["device_id"] for d in c.get("/api/allowlists").json()["mlkem512"]["devices"]] == ["esp32-01"]
    backups = c.get("/api/allowlists").json()["mlkem512"]["backups"]
    assert backups and backups[0]["devices"] == ["esp32-01", "esp32-02"]
    assert c.post("/api/allowlists/mlkem512/restore", json={"name": backups[0]["name"]}).status_code == 200
    assert [d["device_id"] for d in c.get("/api/allowlists").json()["mlkem512"]["devices"]] == ["esp32-01", "esp32-02"]
    assert c.post("/api/allowlists/mlkem512/restore", json={"name": "../../x"}).status_code == 409
    assert c.post("/api/allowlists/nope/restore", json={"name": "x"}).status_code == 404


def test_boards_without_usb(env):
    c, _ = env
    b = c.get("/api/boards").json()
    assert b["boards"] == [] and "arduino_cli" in b["toolchain"]
    assert c.post("/api/boards/identify", json={"port": "/dev/cu.none"}).status_code == 409
    assert c.post("/api/boards/flash/plan", json={"port": "/dev/cu.none", "suite": "mlkem512"}).status_code == 409
    assert c.post("/api/boards/flash", json={"tokens": ["nope"]}).status_code == 400
    assert c.post("/api/boards/provision/plan", json={"port": "/dev/cu.none", "suite": "mlkem512"}).status_code == 409


def test_register_by_hand_with_device_id_and_public_key(env, registry):
    c, device = env
    new_seed = os.urandom(32)
    key = registry.authentication("ed25519").identity_from_seed(new_seed).public_key
    body = {"device_id": "esp32-09", "public_key": f"Device Public Key : {key.hex().upper()}"}
    plan = c.post("/api/registered/plan", json=body).json()
    assert plan["allowed"] and not plan["needs_replace"] and [p["action"] for p in plan["plans"]] == ["add", "add"]
    assert c.post("/api/registered", json={**body, "fingerprint": "SHA256:wrong"}).status_code == 409
    r = c.post("/api/registered", json={**body, "fingerprint": plan["fingerprint"]})
    assert r.status_code == 200, r.text
    lists = c.get("/api/allowlists").json()
    assert all("esp32-09" in [d["device_id"] for d in lists[s]["devices"]] for s in ("classical", "mlkem512"))
    gw_pk = c.state.gateway.gateway.authenticator.gateway_public_key
    from tests.device import TestDevice
    dev = TestDevice(registry, "classical", "esp32-09", gw_pk, seed=new_seed).connect(c.state.gateway.gateway.port)
    assert dev.send("HI") == "SERVER_ACK_FOR_esp32-09: HI"          # the hand-registered device connects

    # a different key for the same ID needs replace=True; the old tunnel is closed
    other = registry.authentication("ed25519").identity_from_seed(os.urandom(32)).public_key.hex()
    p2 = c.post("/api/registered/plan", json={"device_id": "esp32-09", "public_key": other}).json()
    assert p2["needs_replace"]
    assert c.post("/api/registered", json={"device_id": "esp32-09", "public_key": other,
                                           "fingerprint": p2["fingerprint"]}).status_code == 409
    assert c.post("/api/registered", json={"device_id": "esp32-09", "public_key": other,
                                           "fingerprint": p2["fingerprint"], "replace": True}).status_code == 200
    assert wait_for(lambda: all(s["device"] != "esp32-09" for s in c.state.gateway.sessions()))

    # removing takes it out of both allowlists
    r = c.delete("/api/registered/esp32-09").json()
    assert sorted(r["suites"]) == ["classical", "mlkem512"]
    lists = c.get("/api/allowlists").json()
    assert all("esp32-09" not in [d["device_id"] for d in lists[s]["devices"]] for s in ("classical", "mlkem512"))
    assert c.delete("/api/registered/esp32-09").status_code == 404
    c.get("/api/audit")
    assert_no_secrets(c)                       # responses carry fingerprints, never the hex key


def test_register_by_hand_rejects_bad_input_and_duplicates(env, registry):
    c, _ = env
    good = registry.authentication("ed25519").identity_from_seed(os.urandom(32)).public_key.hex()
    for body in ({"device_id": "bad id!", "public_key": good},
                 {"device_id": "x" * 17, "public_key": good},
                 {"device_id": "esp32-09", "public_key": "zz" * 32},
                 {"device_id": "esp32-09", "public_key": good[:-2]}):
        assert c.post("/api/registered/plan", json=body).status_code == 400, body
    # esp32-01's key under another ID is refused
    key01 = json.loads(c.state.provisioner.files["mlkem512"].path.read_text())["esp32-01"]
    plan = c.post("/api/registered/plan", json={"device_id": "esp32-09", "public_key": key01}).json()
    assert not plan["allowed"]
    assert c.post("/api/registered", json={"device_id": "esp32-09", "public_key": key01,
                                           "fingerprint": plan["fingerprint"]}).status_code == 409
