import json
import os
import re

import pytest
from fastapi.testclient import TestClient

from vpn.api.app import create_app
from vpn.api.state import AppOptions

PASSWORD = "correct horse battery staple"
WIFI_PASSWORD = "wifi-secret-pass-77"


class RecordingClient(TestClient):
    """Keeps every response body, so tests can check that nothing secret was ever returned."""

    def request(self, *a, **k):
        r = super().request(*a, **k)
        self.bodies.append(r.text)
        return r


@pytest.fixture
def make_api(tmp_path, registry):
    created = []

    def make(device_keys=None, scanner=None, autostart=True, **opts):
        seed = os.urandom(32)
        paths = {}
        for suite in ("classical", "mlkem512"):
            p = tmp_path / f"{suite}_authorized_devices.json"
            keys = (device_keys or {}).get(suite, {})
            p.write_text(json.dumps({d: k.hex().upper() for d, k in keys.items()}, indent=2) + "\n")
            paths[suite] = p
        options = AppOptions(data_dir=tmp_path / "data", allowlist_paths=paths, gateway_host="127.0.0.1",
                             gateway_port=0, seed=seed, autostart_gateway=autostart,
                             device_options={"scanner": scanner or (lambda: []), "gateway_ip": lambda: "192.168.1.2"},
                             **opts)
        app = create_app(options)
        client = RecordingClient(app)
        client.bodies = []
        client.__enter__()
        created.append(client)
        client.seed = seed
        client.state = app.state.vpn
        return client
    yield make
    for c in created:
        c.__exit__(None, None, None)


def login(client, password=PASSWORD):
    r = client.get("/api/auth/status").json()
    if not r["configured"]:
        r = client.post("/api/auth/setup", json={"password": password})
    else:
        r = client.post("/api/auth/login", json={"password": password})
    assert r.status_code == 200, r.text
    client.headers["X-CSRF-Token"] = r.json()["csrf"]
    return client


def assert_no_secrets(client, *secrets):
    text = "\n".join(client.bodies).lower()
    for s in secrets:
        h = s.hex().lower() if isinstance(s, (bytes, bytearray)) else s.lower()
        for i in range(0, max(1, len(h) - 15), 8):
            assert h[i:i + 16] not in text, "secret found in an API response"
    assert not re.search(r"[0-9a-f]{48,}", text), "long hex string in an API response"
