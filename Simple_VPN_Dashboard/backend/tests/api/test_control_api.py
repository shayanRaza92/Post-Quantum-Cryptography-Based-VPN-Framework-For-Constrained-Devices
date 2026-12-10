"""Crypto configuration (only the two pairs), the pair switch, the gateway, settings (Wi-Fi never returned)."""
import time

from tests.api.conftest import WIFI_PASSWORD, assert_no_secrets, login
from vpn.core.config.originals import load_gateway_seed


def wait_job(c, job_id, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        j = c.get(f"/api/jobs/{job_id}").json()
        if j["state"] != "running":
            return j
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def test_crypto_page_shows_only_the_two_pairs(make_api):
    c = login(make_api(autostart=False))
    d = c.get("/api/crypto").json()
    assert sorted(a["name"] for a in d["algorithms"]) == ["Ed25519", "ML-KEM-512", "X25519"]
    assert [(s["key"], s["id_hex"]) for s in d["suites"]] == [("classical", "0x01"), ("mlkem512", "0x02")]
    mlkem = next(s for s in d["suites"] if s["key"] == "mlkem512")
    assert mlkem["message_sizes"]["handshake_total"] == 1850 and not mlkem["active"]
    assert mlkem["gateway_key_fingerprint"].startswith("SHA256:")
    assert next(s for s in d["suites"] if s["key"] == "classical")["active"]
    assert {p["name"] for p in d["fixed"]} == {"AES-256-GCM", "HKDF-SHA256", "HMAC-SHA256", "SHA-256"}
    for name in ("ECDSA", "RSA", "ECDH", "DH-3072", "ML-DSA"):
        assert name not in str(d)
    assert_no_secrets(c, load_gateway_seed())


def test_pending_pair_and_switch_without_boards(make_api):
    c = login(make_api())
    assert c.get("/api/gateway").json()["suite"]["key"] == "classical"
    bad = c.post("/api/crypto/pending", json={"authentication": "ml-dsa-44", "key_exchange": "ml-kem-512"})
    assert bad.status_code == 400 and "not a supported pair" in bad.json()["detail"]
    assert c.post("/api/crypto/switch/plan").status_code == 409                    # nothing pending
    r = c.post("/api/crypto/pending", json={"authentication": "ed25519", "key_exchange": "ml-kem-512"})
    assert r.json() == {"pending_suite": "mlkem512", "active_suite": "classical"}
    plan = c.post("/api/crypto/switch/plan").json()
    assert (plan["from"], plan["to"], plan["plans"]) == ("classical", "mlkem512", [])
    assert c.post("/api/crypto/switch", json={"tokens": []}).status_code == 400   # must confirm
    job = wait_job(c, c.post("/api/crypto/switch", json={"tokens": [], "confirm": True}).json()["id"])
    assert job["state"] == "done" and job["result"]["switched"] and job["result"]["to"] == "mlkem512"
    g = c.get("/api/gateway").json()
    assert g["running"] and g["suite"]["key"] == "mlkem512"
    assert c.get("/api/crypto").json()["pending_suite"] is None
    actions = [e["action"] for e in c.state.audit.entries()]
    assert actions[-3:] == ["select_pair", "switch_pair_started", "switch_pair"]


def test_simple_mode_endpoint(make_api):
    c = login(make_api())
    same = c.post("/api/mode", json={"suite": "classical"}).json()
    assert same["to"] is None                                                       # already active
    plan = c.post("/api/mode", json={"suite": "mlkem512"}).json()
    assert (plan["from"], plan["to"], plan["plans"]) == ("classical", "mlkem512", [])
    assert c.post("/api/mode", json={"suite": "pqc"}).status_code == 400


def test_gateway_controls_and_payload_toggle(make_api):
    c = login(make_api())
    assert c.post("/api/gateway/stop").json()["running"] is False
    assert c.post("/api/gateway/start").json()["running"] is True
    assert c.post("/api/gateway/start").status_code == 409                          # already running
    assert c.post("/api/gateway/restart").json()["running"] is True
    assert c.post("/api/gateway/bogus").status_code == 404
    assert c.post("/api/gateway-payloads", json={"show": True}).json() == {"show_payloads": True}
    assert c.state.gateway.gateway.show_payloads is True


def test_settings_and_wifi_never_returned(make_api):
    c = login(make_api(autostart=False))
    s = c.get("/api/settings").json()
    assert s["gateway"]["ports"] == {"classical": 9000, "mlkem512": 9200} and s["wifi"]["wifi_configured"] is False
    r = c.put("/api/settings/wifi", json={"ssid": "Samsung Test", "password": WIFI_PASSWORD})
    assert r.status_code == 200 and r.json()["wifi_password"] == "********" and "Samsung Test" not in r.text
    assert c.put("/api/settings/wifi", json={"ssid": "x", "password": "short"}).status_code in (400, 422)
    bad = c.put("/api/settings/gateway", json={"rekey_max_messages": 10})
    assert bad.status_code == 400 and "rekey_max_messages" in bad.json()["detail"]
    ok = c.put("/api/settings/gateway", json={"tunnel_idle_timeout": 45})
    assert ok.json()["restart_required"] and c.get("/api/settings").json()["gateway"]["tunnel_idle_timeout"] == 45
    events = c.get("/api/events?limit=1000").json()["events"]
    assert c.delete("/api/settings/wifi").json()["wifi_configured"] is False
    assert_no_secrets(c, WIFI_PASSWORD, "Samsung Test".encode().hex())
    assert all("Samsung Test" not in b for b in c.bodies[1:])
    assert any(e["phase"] == "audit" for e in events)
