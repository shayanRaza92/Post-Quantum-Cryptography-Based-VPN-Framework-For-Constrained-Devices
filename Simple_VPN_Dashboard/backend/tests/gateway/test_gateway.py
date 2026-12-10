"""The gateway end to end on localhost with the test device: every phase in sequence, for both suites."""
import json
import os
import time

import pytest

from vpn.core.config import GatewaySettings
from vpn.core.events import EventBus, Phase
from vpn.core.fingerprint import fingerprint
from vpn.gateway import Gateway
from vpn.phases.teardown import CloseReason
from tests import originals
from tests.device import Rejected, TestDevice
from tests.phases.conftest import assert_no_secret_in_events

FAST = dict(rate_limit_max_per_ip=1000, rekey_min_interval=0, allowlist_recheck_interval=0.5,
            tunnel_poll_interval=0.05)


def wait_for(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


class Env:
    def __init__(self, registry, suite_key, tmp_path, blocked=None, **settings):
        self.registry, self.suite_key = registry, suite_key
        self.bus = EventBus()
        self.alg = registry.authentication(registry.suite(suite_key).authentication)
        self.seeds = {f"esp32-0{i}": os.urandom(32) for i in (1, 2)}
        self.path = tmp_path / "authorized_devices.json"
        self.write({d: self.alg.identity_from_seed(s).public_key for d, s in self.seeds.items()})
        self.blocked = blocked if blocked is not None else set()
        self.gw = Gateway(suite_key, self.bus, GatewaySettings(**dict(FAST, **settings)), registry=registry,
                          allowlist_path=self.path, is_blocked=lambda d: d in self.blocked,
                          seed=os.urandom(32), host="127.0.0.1", port=0)
        self.gw.start()

    def write(self, keys):
        self.path.write_text(json.dumps({d: k.hex() for d, k in keys.items()}))
        st = self.path.stat()
        os.utime(self.path, ns=(st.st_atime_ns, time.time_ns() + 1_000_000))

    def device(self, device_id="esp32-01"):
        return TestDevice(self.registry, self.suite_key, device_id, self.gw.authenticator.gateway_public_key,
                          seed=self.seeds.get(device_id))

    def closes(self):
        return [e.details["reason"] for e in self.bus.recent(phase=Phase.TEARDOWN)]


@pytest.fixture(params=["classical", "mlkem512"])
def env(request, registry, tmp_path):
    e = Env(registry, request.param, tmp_path)
    yield e
    e.gw.stop()


def test_full_session_every_phase(env):
    dev = env.device().connect(env.gw.port)
    assert dev.send("PING #1") == "SERVER_ACK_FOR_esp32-01: PING #1"
    assert wait_for(lambda: env.gw.session_list())
    spi0 = env.gw.session_list()[0]["spi"]
    dev.rekey()
    assert dev.send("PING #2") == "SERVER_ACK_FOR_esp32-01: PING #2"
    dev.rekey()
    assert dev.send("PING #3") == "SERVER_ACK_FOR_esp32-01: PING #3"
    # the reply can reach the device a moment before the gateway updates its counters
    assert wait_for(lambda: env.gw.session_list()[0]["frames_out"] == 5)
    (s,) = env.gw.session_list()
    sizes = env.gw.sizes
    assert s["device"] == "esp32-01" and s["state"] == "tunnel" and s["suite"] == env.suite_key
    assert s["rekeys"] == 2 and s["epoch"] == 2 and s["spi"] != spi0 and s["spi"] == dev.tunnel.sa.spi_hex
    assert s["frames_in"] == 5 and s["frames_out"] == 5
    assert s["bytes_in"] == sizes.msg1_client_hello + sizes.msg3_client_proof + 2 * sizes.rekey_request_frame + 3 * 34
    assert s["last_processing_ms"] > 0 and s["handshake_ms"] >= s["handshake_gateway_ms"] > 0
    assert s["connected_since"] and s["last_rekey_at"]
    dev.close()
    assert wait_for(lambda: env.gw.session_list() == [] and env.bus.recent(phase=Phase.TEARDOWN))
    phases = [e.diagram_phase for e in env.bus.recent(limit=1000) if e.diagram_phase is not None]
    assert phases[0] == 0 and phases[-1] == 5 and set(phases) == {0, 1, 2, 3, 4, 5}
    assert phases == sorted(phases[:phases.index(3)]) + phases[phases.index(3):]   # 0 -> 1 -> 2 before the tunnel
    assert env.closes() == ["peer_closed"]
    assert_no_secret_in_events(env.bus, dev.k_session, dev.tunnel.sa.k_c2s, dev.tunnel.sa.k_s2c, *dev.messages)
    assert dev.k_session.hex()[:16] not in json.dumps(env.gw.status()) + json.dumps(env.gw.session_list())
    sid = env.bus.recent(phase=Phase.TEARDOWN)[-1].session_id                 # one session, every phase 0-5
    assert {e.diagram_phase for e in env.bus.recent(limit=1000, session_id=sid)} >= {0, 1, 2, 3, 4, 5}


def test_new_session_replaces_old_one(env):
    old = env.device().connect(env.gw.port)
    old.send("a")
    new = env.device().connect(env.gw.port)
    assert old.closed_by_peer()
    assert new.send("b") == "SERVER_ACK_FOR_esp32-01: b"
    assert wait_for(lambda: "replaced" in env.closes())
    assert len(env.gw.session_list()) == 1


def test_two_devices_and_admin_disconnect(env):
    d1, d2 = env.device("esp32-01").connect(env.gw.port), env.device("esp32-02").connect(env.gw.port)
    d1.send("x"), d2.send("y")
    assert sorted(s["device"] for s in env.gw.session_list()) == ["esp32-01", "esp32-02"]
    assert env.gw.disconnect("esp32-01") and not env.gw.disconnect("esp32-77")
    assert d1.closed_by_peer()
    assert d2.send("still up") == "SERVER_ACK_FOR_esp32-02: still up"
    assert wait_for(lambda: env.closes() == ["admin_disconnect"])


def test_revocation_closes_the_tunnel(env):
    dev = env.device().connect(env.gw.port)
    dev.send("x")
    env.write({"esp32-02": env.alg.identity_from_seed(env.seeds["esp32-02"]).public_key})   # esp32-01 removed
    assert dev.closed_by_peer(timeout=3)
    assert wait_for(lambda: env.closes() == ["revoked"])
    with pytest.raises(Rejected):
        env.device().connect(env.gw.port)


def test_block_closes_the_tunnel_and_refuses_reconnects(env):
    dev = env.device().connect(env.gw.port)
    dev.send("x")
    env.blocked.add("esp32-01")
    assert dev.closed_by_peer(timeout=3)
    assert wait_for(lambda: "blocked" in env.closes())
    with pytest.raises(Rejected) as e:
        env.device().connect(env.gw.port)
    assert e.value.outcome == "closed"


def test_tampered_frame_closes_the_tunnel(env):
    dev = env.device().connect(env.gw.port)
    frame = dev.tunnel.seal(b"hello")
    dev.sock.sendall(frame[:-1] + bytes([frame[-1] ^ 1]))
    assert dev.closed_by_peer()
    assert wait_for(lambda: env.closes() == ["tunnel_error"])
    err = [e for e in env.bus.recent(phase=Phase.DATA_TUNNEL) if "Tunnel error" in e.message]
    assert "authentication FAILED" in err[0].message


def test_stop_closes_everything_and_frees_the_port(env, registry, tmp_path):
    devs = [env.device(d).connect(env.gw.port) for d in ("esp32-01", "esp32-02")]
    port = env.gw.port
    env.gw.stop()
    assert all(d.closed_by_peer() for d in devs)
    assert sorted(env.closes()) == ["gateway_stopped", "gateway_stopped"]
    assert not env.gw.running
    again = Gateway(env.suite_key, EventBus(), GatewaySettings(**FAST), registry=registry, allowlist_path=env.path,
                    seed=os.urandom(32), host="127.0.0.1", port=port)
    again.start()
    again.stop()


def test_rate_limit_drops_connections(registry, tmp_path):
    env = Env(registry, "classical", tmp_path, rate_limit_max_per_ip=2)
    try:
        for _ in range(2):
            env.device().connect(env.gw.port).close()
        with pytest.raises(Rejected):
            env.device().connect(env.gw.port)
        assert any(e.details.get("reason") == "rate_limit" for e in env.bus.recent(phase=Phase.CONNECTION))
    finally:
        env.gw.stop()


@pytest.mark.parametrize("suite_key", ["classical", "mlkem512"])
def test_default_identity_is_the_key_the_boards_pin(registry, tmp_path, suite_key):
    """Without a test seed the gateway uses the existing seed, so the current boards still connect.
    The seed is never part of the status the dashboard shows."""
    path = tmp_path / "a.json"
    path.write_text("{}")
    gw = Gateway(suite_key, EventBus(), registry=registry, allowlist_path=path)
    pinned = originals.pinned_gateway_public_key(suite_key)
    assert gw.gateway_public_key_fingerprint == fingerprint(pinned)
    from vpn.core.config.originals import load_gateway_seed
    seed_hex = load_gateway_seed().hex()
    assert seed_hex[:16] not in json.dumps(gw.status()).lower()


def test_duplicate_keys_are_flagged_on_start(registry, tmp_path):
    bus = EventBus()
    alg = registry.authentication("ed25519")
    k = alg.identity_from_seed(bytes(32)).public_key.hex()
    path = tmp_path / "a.json"
    path.write_text(json.dumps({"esp32-03": k, "esp32-04": k}))
    gw = Gateway("classical", bus, registry=registry, allowlist_path=path, seed=os.urandom(32),
                 host="127.0.0.1", port=0)
    gw.start()
    gw.stop()
    (warn,) = bus.recent(phase=Phase.DEVICES)
    assert warn.details["devices"] == ["esp32-03", "esp32-04"]
