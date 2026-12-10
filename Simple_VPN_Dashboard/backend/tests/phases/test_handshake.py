"""Phase 1 on the wire: MSG 1-4 sizes and layout, transcripts, every accept / reject path."""
import json
import os
import socket
import threading
import time

import pytest

from vpn.core.config.protocol import AUTH_FAIL_TOKEN, CLIENT_TRANSCRIPT_LABEL, SERVER_TRANSCRIPT_LABEL
from vpn.core.events import Phase, Status
from vpn.phases.authentication import Authenticator, DeviceAllowlist
from vpn.phases.context import SessionContext
from vpn.phases.handshake import (HandshakeResponder, HelloError, build_verdict, client_transcript_digest,
                                  device_id_field, parse_client_hello, server_transcript_digest)
from vpn.phases.key_exchange import KeyExchangeStep
from vpn.phases.security_association import handshake_hash
from tests.device import Rejected, TestDevice
from tests.phases.conftest import assert_no_secret_in_events

EXPECTED_SIZES = {"classical": (82, 128, 96, 40), "mlkem512": (850, 864, 96, 40)}   # sequence diagrams


class OneShotResponder:
    """Listens on localhost, runs the responder on the first connection, keeps the result."""

    def __init__(self, registry, bus, suite_key, allowlist_path, timeout_s=5.0, blocked=()):
        suite = registry.suite(suite_key)
        alg = registry.authentication(suite.authentication)
        self.gateway_identity = alg.identity_from_seed(os.urandom(32))
        allowlist = DeviceAllowlist(allowlist_path, alg, bus, is_blocked=lambda d: d in blocked)
        self.responder = HandshakeResponder(suite, Authenticator(alg, self.gateway_identity, allowlist),
                                            KeyExchangeStep(registry.key_exchange(suite.key_exchange)), timeout_s)
        self.suite, self.bus = suite, bus
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        self.result, self.done = None, threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        conn, peer = self.server.accept()
        try:
            self.result = self.responder.run(conn, SessionContext("s1", peer, self.suite, self.bus))
        finally:
            conn.close()
            self.server.close()
            self.done.set()


@pytest.fixture(params=["classical", "mlkem512"])
def setup(request, registry, bus, tmp_path):
    suite_key = request.param
    suite = registry.suite(suite_key)
    device_seed = os.urandom(32)
    dev_pk = registry.authentication(suite.authentication).identity_from_seed(device_seed).public_key
    path = tmp_path / "authorized_devices.json"
    path.write_text(json.dumps({"esp32-01": dev_pk.hex()}))

    def start(**kw):
        resp = OneShotResponder(registry, bus, suite_key, path, **kw)
        dev = TestDevice(registry, suite_key, "esp32-01", resp.gateway_identity.public_key, seed=device_seed)
        return resp, dev
    return suite_key, start


def test_successful_handshake(setup, bus):
    suite_key, start = setup
    resp, dev = start()
    dev.connect(resp.port)
    assert resp.done.wait(5)
    r = resp.result
    assert tuple(len(m) for m in dev.messages) == EXPECTED_SIZES[suite_key]
    assert r.device_id == "esp32-01" and r.k_session == dev.k_session
    assert r.handshake_hash == handshake_hash(*dev.messages, dev.public_key, resp.gateway_identity.public_key)
    assert r.bytes_received + r.bytes_sent == sum(EXPECTED_SIZES[suite_key])
    assert 0 < r.gateway_ms <= r.duration_ms
    hs = [e.message for e in bus.recent(phase=Phase.HANDSHAKE)]
    assert [m.split(" (")[0] for m in hs] == ["MSG 1 Client Hello received", "MSG 2 Server Proof sent",
                                             "MSG 3 Client Proof received", "MSG 4 AUTH_OK sent",
                                             "Mutual authentication and key exchange complete"]
    assert all(e.session_id == "s1" and e.device == "esp32-01" for e in bus.recent(phase=Phase.HANDSHAKE))
    assert_no_secret_in_events(bus, r.k_session, r.handshake_hash, dev.public_key, *dev.messages)
    dev.close()


@pytest.mark.parametrize("case", ["unregistered", "wrong-suite", "wrong-version", "bad-device-id", "embedded-nul",
                                  "blocked", "invalid-key-share"])
def test_rejected_before_msg2_without_verdict(setup, registry, bus, case):
    suite_key, start = setup
    resp, dev = start(blocked={"esp32-01"} if case == "blocked" else ())
    kw = {}
    if case == "unregistered":
        dev.device_id = "esp32-99"
    elif case == "wrong-suite":
        kw["mutate_msg1"] = lambda m: m[:1] + bytes([0x03 if suite_key == "classical" else 0x01]) + m[2:]
    elif case == "wrong-version":
        kw["mutate_msg1"] = lambda m: b"\x02" + m[1:]
    elif case == "bad-device-id":
        kw["mutate_msg1"] = lambda m: m[:2] + b"esp32 01".ljust(16, b"\0") + m[18:]
    elif case == "embedded-nul":
        kw["mutate_msg1"] = lambda m: m[:2] + b"esp\x0032".ljust(16, b"\0") + m[18:]
    elif case == "invalid-key-share":
        kw["client_share"] = b"\x00" * 32 if suite_key == "classical" else b"\xff" * 800
    with pytest.raises(Rejected) as e:
        dev.connect(resp.port, **kw)
    assert e.value.outcome == "closed" and resp.done.wait(5) and resp.result is None
    assert not any("MSG 2 Server Proof sent" in ev.message for ev in bus.recent(phase=Phase.HANDSHAKE))
    dev.close()


@pytest.mark.parametrize("case", ["bad-signature", "bad-tag", "no-msg3"])
def test_rejected_after_msg2_with_auth_no(setup, bus, case):
    suite_key, start = setup
    resp, dev = start(timeout_s=1.0)
    if case == "no-msg3":
        dev.connect(resp.port, stop_after_msg2=True)
        t0 = time.monotonic()
        assert dev.sock.recv(8) == AUTH_FAIL_TOKEN                  # AUTH_NO after the handshake timeout
        assert 0.5 < time.monotonic() - t0 < 3
    else:
        with pytest.raises(Rejected) as e:
            dev.connect(resp.port, corrupt_signature=case == "bad-signature", corrupt_tag=case == "bad-tag")
        assert e.value.outcome == "AUTH_NO"
    assert resp.done.wait(5) and resp.result is None
    last = bus.recent(phase=Phase.HANDSHAKE)[-1]
    assert last.message.startswith("MSG 4 AUTH_NO") and last.bytes == 8 and last.status is Status.FAIL
    dev.close()


# ------------------------------------------------------------------ pure functions
def test_parse_client_hello():
    share = os.urandom(32)
    raw = bytes([1, 1]) + device_id_field("esp32-01") + b"N" * 32 + share
    hello = parse_client_hello(raw, 0x01, 32)
    assert (hello.device_id, hello.client_nonce, hello.client_share) == ("esp32-01", b"N" * 32, share)
    assert parse_client_hello(bytes([1, 1]) + b"a" * 16 + b"N" * 32 + share, 1, 32).device_id == "a" * 16
    for bad in (raw[:-1], raw[:1] + b"\x03" + raw[2:], b"\x00" + raw[1:],
                raw[:2] + b"\x00" * 16 + raw[18:], raw[:2] + b"ab/c".ljust(16, b"\0") + raw[18:]):
        with pytest.raises(HelloError):
            parse_client_hello(bad, 0x01, 32)
    for bad_id in ("", "x" * 17, "a b", "é"):
        with pytest.raises(ValueError):
            device_id_field(bad_id)


def test_transcripts_and_verdict():
    import hashlib
    m1, n, s, m2 = os.urandom(82), os.urandom(32), os.urandom(32), os.urandom(128)
    assert server_transcript_digest(m1, n, s) == hashlib.sha256(SERVER_TRANSCRIPT_LABEL + m1 + n + s).digest()
    assert client_transcript_digest(m1, m2) == hashlib.sha256(CLIENT_TRANSCRIPT_LABEL + m1 + m2).digest()
    assert build_verdict(False) == b"AUTH_NO\n" and build_verdict(True, b"t" * 32) == b"AUTH_OK\n" + b"t" * 32
    with pytest.raises(ValueError):
        build_verdict(True, b"short")
