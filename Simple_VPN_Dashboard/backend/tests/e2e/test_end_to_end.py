"""
End to end, for the two modes (Classical and ML-KEM-512): the dashboard backend with its gateway, driven
through the API exactly as the pages do, and a test device on the other side of a real TCP connection.

  switch to the mode (ML-KEM-512: the switch flow) -> device handshake with the diagram's message sizes
  -> encrypted data -> two rekeys started by the device -> devices list, session events (phases 0-5),
  live WebSocket -> disconnect -> block / unblock -> wrong key gets AUTH_NO
  -> no key material, seed or Wi-Fi password in any response or in the traffic view.
"""
import json
import os
import time

import pytest

from tests.api.conftest import WIFI_PASSWORD, assert_no_secrets, login, make_api  # noqa: F401
from tests.device import Rejected, TestDevice
from vpn.core.config.originals import load_gateway_seed

SIZES = {"classical": (82, 128, 96, 40), "mlkem512": (850, 864, 96, 40)}
NAMES = {"classical": ("ed25519", "x25519"), "mlkem512": ("ed25519", "ml-kem-512")}


def wait(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        v = cond()
        if v:
            return v
        time.sleep(0.05)
    raise AssertionError("timed out")


@pytest.mark.parametrize("suite", ["classical", "mlkem512"])
def test_full_flow(make_api, registry, suite):  # noqa: F811
    alg = registry.authentication(registry.suite(suite).authentication)
    seed = os.urandom(32)
    c = login(make_api(device_keys={suite: {"esp32-01": alg.identity_from_seed(seed).public_key}}))
    c.put("/api/settings/wifi", json={"ssid": "E2E Network", "password": WIFI_PASSWORD})
    assert c.put("/api/settings/gateway", json={"rekey_min_interval": 0, "rate_limit_max_per_ip": 100}).status_code == 200

    # ---- choose the pair the way the Crypto Configuration page does
    if suite == "mlkem512":                               # classical is the default mode
        assert c.post("/api/crypto/pending", json=dict(zip(("authentication", "key_exchange"), NAMES[suite]))).json()["pending_suite"] == "mlkem512"
        job = c.post("/api/crypto/switch", json={"tokens": [], "confirm": True}).json()
        assert wait(lambda: c.get(f"/api/jobs/{job['id']}").json()["state"] != "running")
        assert c.get(f"/api/jobs/{job['id']}").json()["result"]["switched"]
    else:
        c.post("/api/gateway/restart")                     # apply the new settings
    gw = c.get("/api/gateway").json()
    assert gw["running"] and gw["suite"]["key"] == suite and gw["message_sizes"]["handshake_total"] == sum(SIZES[suite])
    port = gw["port"]
    gw_pk = c.state.gateway.gateway.authenticator.gateway_public_key
    device = lambda s=seed: TestDevice(registry, suite, "esp32-01", gw_pk, seed=s)

    with c.websocket_connect("/api/ws", headers={"origin": "http://127.0.0.1:5173"}) as ws:
        # ---- phase 1: handshake with the exact sizes of the sequence diagram
        dev = device().connect(port)
        assert tuple(len(m) for m in dev.messages) == SIZES[suite]
        # ---- phase 3: encrypted data, phase 4: two rekeys started by the device
        for i in range(5):
            assert dev.send(f"[esp32-01] STATUS_PING #{i}") == f"SERVER_ACK_FOR_esp32-01: [esp32-01] STATUS_PING #{i}"
        dev.rekey()
        assert dev.send("after rekey 1").endswith("after rekey 1")
        dev.rekey()
        assert dev.send("after rekey 2").endswith("after rekey 2")

        row = wait(lambda: next((d for d in c.get("/api/devices").json()["devices"] if d["device_id"] == "esp32-01" and d["online"]), None))
        assert row["suite"] == suite and row["ip"] == "127.0.0.1" and row["rekeys"] == 2 and row["epoch"] == 2
        assert row["spi"] == dev.tunnel.sa.spi_hex and row["processing_ms_avg"] > 0 and row["last_rekey_at"]
        assert row["bytes_in"] > SIZES[suite][0] + SIZES[suite][2]
        sid = row["session_id"]

        # ---- phase 5: the admin disconnects the device
        assert c.post("/api/devices/esp32-01/disconnect").status_code == 200
        assert dev.closed_by_peer()

        seen = []
        while not any(m["type"] == "event" and m["event"]["phase"] == "teardown" and m["event"]["session_id"] == sid for m in seen):
            seen.append(ws.receive_json())
            assert len(seen) < 2000
        live_phases = {m["event"]["diagram_phase"] for m in seen if m["type"] == "event" and m["event"]["session_id"] == sid}
        assert live_phases >= {0, 1, 2, 3, 4, 5}

    timeline = c.get(f"/api/sessions/{sid}").json()
    assert {e["diagram_phase"] for e in timeline["events"]} >= {0, 1, 2, 3, 4, 5}
    msgs = {e["message"].split(" (")[0]: e["bytes"] for e in timeline["events"] if e["phase"] == "handshake" and e["message"].startswith("MSG")}
    assert [msgs[k] for k in ("MSG 1 Client Hello received", "MSG 2 Server Proof sent", "MSG 3 Client Proof received",
                              "MSG 4 AUTH_OK sent")] == list(SIZES[suite])
    teardown = next(e for e in timeline["events"] if e["phase"] == "teardown")
    assert teardown["details"]["reason"] == "admin_disconnect" and teardown["details"]["rekeys"] == 2

    # ---- revocation from the dashboard
    c.post("/api/devices/esp32-01/block", json={"reason": "e2e"})
    with pytest.raises(Rejected):
        device().connect(port)
    c.post("/api/devices/esp32-01/unblock")
    device().connect(port).close()
    with pytest.raises(Rejected) as e:
        device(os.urandom(32)).connect(port)                # same ID, wrong key
    assert e.value.outcome == "AUTH_NO"

    recent = c.get("/api/sessions").json()["sessions"]
    assert any(s["session_id"] == sid and s["close_reason"] == "admin_disconnect" for s in recent)
    actions = [a["action"] for a in c.state.audit.entries()]
    assert {"disconnect", "block", "unblock", "settings_wifi", "settings_gateway"} <= set(actions)

    # ---- nothing secret anywhere
    secrets = [dev.k_session, dev.tunnel.sa.k_c2s, dev.tunnel.sa.k_s2c, c.seed, load_gateway_seed(), WIFI_PASSWORD]
    assert_no_secrets(c, *secrets)
    traffic = c.get("/api/traffic").json()["items"]                 # the with / without VPN view
    assert traffic and all(s.hex()[:16] not in str(traffic) for s in secrets if isinstance(s, bytes))
