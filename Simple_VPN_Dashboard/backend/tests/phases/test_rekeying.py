"""Phase 4: rekey requested by the device, policy checks (same rules as tunnel_session.py)."""
import os
import struct

import pytest

from vpn.core.config import GatewaySettings
from vpn.core.config.protocol import MSG_REKEY_REQ, MSG_REKEY_RESP
from vpn.core.events import Phase, Status
from vpn.phases.data_tunnel import SecureTunnel, TunnelError
from vpn.phases.rekeying import RekeyPolicy, Rekeyer
from tests.phases.conftest import assert_no_secret_in_events

SUITES = [("classical", "x25519"), ("mlkem512", "ml-kem-512")]


def tunnels():
    k, th = os.urandom(32), os.urandom(32)
    return SecureTunnel(k, th, "server"), SecureTunnel(k, th, "client")


@pytest.mark.parametrize("suite,kex_id", SUITES)
def test_rekey_round_trip(registry, make_ctx, bus, suite, kex_id):
    alg = registry.key_exchange(kex_id)
    server, client = tunnels()
    rekeyer = Rekeyer(alg, RekeyPolicy(GatewaySettings(rekey_min_interval=0)))
    sizes = registry.message_sizes(registry.suite(suite))
    for epoch in (1, 2):
        old_spi = server.sa.spi_hex
        kex = alg.initiate()
        req = client.seal(struct.pack(">I", epoch) + kex.client_share, MSG_REKEY_REQ)
        assert len(req) == sizes.rekey_request_frame
        (frame,) = server.feed(req)
        sent = []
        out = rekeyer.handle(make_ctx(suite, "esp32-01"), server, frame.payload, frame.wire_bytes, sent.append)
        assert len(sent[0]) == sizes.rekey_response_frame
        (resp,) = client.feed(sent[0])                                    # sealed with the OLD keys
        assert resp.msg_type == MSG_REKEY_RESP and resp.payload[:4] == struct.pack(">I", epoch)
        client.rekey(kex.finish(resp.payload[4:]), epoch)
        assert (out.epoch, out.old_spi, out.new_spi) == (epoch, old_spi, server.sa.spi_hex)
        assert server.sa.spi == client.sa.spi and server.tx_seq == server.rx_seq == 0
        assert [f.payload for f in server.feed(client.seal(b"new keys"))] == [b"new keys"]
    evs = bus.recent(phase=[Phase.REKEYING, Phase.SECURITY_ASSOCIATION])
    assert [e.phase for e in evs] == [Phase.REKEYING, Phase.SECURITY_ASSOCIATION] * 2
    assert "requested by the device" in evs[0].message
    assert_no_secret_in_events(bus, server.sa.k_c2s, server.sa.k_s2c)


@pytest.mark.parametrize("payload_fn,match", [
    (lambda share: struct.pack(">I", 1) + share[:-1], "malformed REKEY_REQ"),
    (lambda share: struct.pack(">I", 2) + share, "expected 1"),
    (lambda share: struct.pack(">I", 0) + share, "expected 1"),
], ids=["short", "skipped-epoch", "old-epoch"])
def test_rekey_request_checks(registry, make_ctx, bus, payload_fn, match):
    alg = registry.key_exchange("x25519")
    server, _ = tunnels()
    with pytest.raises(TunnelError, match=match):
        Rekeyer(alg, RekeyPolicy(GatewaySettings(rekey_min_interval=0))).handle(
            make_ctx("classical"), server, payload_fn(alg.initiate().client_share), 63, lambda b: None)
    (ev,) = bus.recent(phase=Phase.REKEYING)
    assert ev.status is Status.FAIL and server.epoch == 0


def test_rekey_too_soon_is_refused(registry, make_ctx):
    alg = registry.key_exchange("x25519")
    server, _ = tunnels()
    with pytest.raises(TunnelError, match="minimum 5 s"):
        Rekeyer(alg, RekeyPolicy(GatewaySettings())).handle(
            make_ctx("classical"), server, struct.pack(">I", 1) + alg.initiate().client_share, 63, lambda b: None)


@pytest.mark.parametrize("suite,kex_id,bad,match", [
    ("classical", "x25519", b"\x00" * 32, "invalid X25519 key in REKEY_REQ"),
    ("mlkem512", "ml-kem-512", b"\xff" * 800, "invalid ML-KEM-512 key in REKEY_REQ"),
], ids=["x25519-low-order", "ml-kem-bad-ek"])
def test_invalid_key_share_in_rekey(registry, make_ctx, suite, kex_id, bad, match):
    server, _ = tunnels()
    sent = []
    with pytest.raises(TunnelError, match=match):
        Rekeyer(registry.key_exchange(kex_id), RekeyPolicy(GatewaySettings(rekey_min_interval=0))).handle(
            make_ctx(suite), server, struct.pack(">I", 1) + bad, 0, sent.append)
    assert sent == [] and server.epoch == 0


def test_data_policy(monkeypatch):
    policy = RekeyPolicy(GatewaySettings(rekey_max_messages=1001))
    server, client = tunnels()
    server.rx_seq = 1001
    policy.check_data_allowed(server)
    server.rx_seq = 1002
    with pytest.raises(TunnelError, match="1002 messages with one key"):
        policy.check_data_allowed(server)
    server.rx_seq = 0
    server.key_started -= 601
    with pytest.raises(TunnelError, match="older than 600 s"):
        policy.check_data_allowed(server)
