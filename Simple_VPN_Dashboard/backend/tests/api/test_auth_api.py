"""Admin login: first-visit setup, hashed password, cookie session + CSRF, rate limit, logout, reset."""
import subprocess
import sys
from pathlib import Path

from tests.api.conftest import PASSWORD, login

PROTECTED = [("get", "/api/overview"), ("get", "/api/devices"), ("get", "/api/events"), ("get", "/api/crypto"),
             ("get", "/api/settings"), ("get", "/api/traffic"), ("post", "/api/gateway/stop"),
             ("post", "/api/devices/esp32-01/block")]


def test_setup_login_logout(make_api):
    c = make_api(autostart=False)
    assert c.get("/api/auth/status").json() == {"configured": False, "logged_in": False, "csrf": None,
                                                "expires": None}
    assert c.get("/api/health").json() == {"ok": True}
    for method, path in PROTECTED:
        assert getattr(c, method)(path).status_code == 401
    assert c.post("/api/auth/setup", json={"password": "short"}).status_code == 400
    r = c.post("/api/auth/setup", json={"password": PASSWORD})
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/api" in cookie
    csrf = r.json()["csrf"]
    assert c.post("/api/auth/setup", json={"password": PASSWORD + "x"}).status_code == 409   # only once
    assert c.get("/api/overview").status_code == 200                 # GET needs the cookie only
    assert c.post("/api/gateway/stop").status_code == 403            # changes need the CSRF header too
    assert c.post("/api/gateway/stop", headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert c.post("/api/gateway/stop", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert c.get("/api/overview").status_code == 401
    stored = c.state.db.query("SELECT password_hash FROM admin")[0]["password_hash"]
    assert stored.startswith("scrypt$") and PASSWORD not in stored
    assert all(PASSWORD not in b for b in c.bodies)
    actions = [e["action"] for e in c.state.audit.entries()]
    assert actions == ["admin_password_created", "gateway_stop", "logout"]


def test_wrong_password_rate_limit(make_api):
    c = make_api(autostart=False)
    login(c)
    c.cookies.clear()
    for _ in range(5):
        assert c.post("/api/auth/login", json={"password": "wrong password!!"}).status_code == 401
    assert c.post("/api/auth/login", json={"password": PASSWORD}).status_code == 429      # locked for a while
    assert [e["action"] for e in c.state.audit.entries()].count("login_failed") == 6


def test_change_password_logs_out_everywhere(make_api):
    c = make_api(autostart=False)
    login(c)
    assert c.post("/api/auth/password", json={"current": "nope", "new": "x" * 12}).status_code == 403
    assert c.post("/api/auth/password", json={"current": PASSWORD, "new": "short"}).status_code == 400
    assert c.post("/api/auth/password", json={"current": PASSWORD, "new": "a new password 123"}).status_code == 200
    assert c.get("/api/overview").status_code == 401
    login(c, "a new password 123")


def test_reset_password_script(make_api, tmp_path):
    c = make_api(autostart=False)
    login(c)
    script = Path(__file__).resolve().parents[2] / "scripts" / "reset_password.py"
    out = subprocess.run([sys.executable, str(script), "--data-dir", str(tmp_path / "data")], capture_output=True,
                         text=True)
    assert out.returncode == 0, out.stderr
    assert c.get("/api/auth/status").json()["configured"] is False
    assert c.get("/api/overview").status_code == 401
