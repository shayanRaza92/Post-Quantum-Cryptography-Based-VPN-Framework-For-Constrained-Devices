"""Phase 3: AES-256-GCM frames, sequence numbers, ACKs, hidden payloads."""
import os
import struct
import time

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vpn.core.config.protocol import MSG_DATA, MSG_REKEY_REQ
from vpn.core.events import Level, Phase
from vpn.phases.data_tunnel import (MAX_PAYLOAD, DataHandler, SecureTunnel, TunnelError, ack_payload,
                                    payload_preview)
from tests.phases.conftest import assert_no_secret_in_events


@pytest.fixture
def pair():
    k, th = os.urandom(32), os.urandom(32)
    return SecureTunnel(k, th, "server"), SecureTunnel(k, th, "client")


def test_frame_layout_nonce_and_aad(pair):
    server, client = pair
    frame = client.seal(b"hello")
    length, seq = struct.unpack(">HQ", frame[:10])
    assert length == 8 + 1 + 5 + 16 == len(frame) - 2 and seq == 0
    aad = struct.pack(">II", client.sa.spi, 0) + frame[:10]
    nonce = struct.pack(">IQ", 1, 0)                                     # C2S = 1
    assert AESGCM(client.sa.k_c2s).decrypt(nonce, frame[10:], aad) == bytes([MSG_DATA]) + b"hello"


def test_round_trip_in_both_directions_and_partial_frames(pair):
    server, client = pair
    data = client.seal(b"one") + client.seal(b"two", MSG_REKEY_REQ)
    frames = list(server.feed(data[:7])) + list(server.feed(data[7:]))
    assert [(f.seq, f.msg_type, f.payload) for f in frames] == [(0, MSG_DATA, b"one"), (1, MSG_REKEY_REQ, b"two")]
    assert frames[0].wire_bytes == 30 and frames[0].type_name == "DATA"
    assert [f.payload for f in client.feed(server.seal(b"ack"))] == [b"ack"]


def test_replay_reorder_and_tampering_are_rejected(pair):
    server, client = pair
    f0, f1 = client.seal(b"a"), client.seal(b"b")
    with pytest.raises(TunnelError, match="replay/reorder"):
        list(server.feed(f1))
    server2, client2 = SecureTunnel(b"k" * 32, b"t" * 32), SecureTunnel(b"k" * 32, b"t" * 32, "client")
    good = client2.seal(b"x")
    bad = good[:-1] + bytes([good[-1] ^ 1])
    with pytest.raises(TunnelError, match="authentication FAILED"):
        list(server2.feed(bad))


def test_frame_from_another_sa_or_direction_fails():
    k, th = os.urandom(32), os.urandom(32)
    client = SecureTunnel(k, th, "client")
    other = SecureTunnel(k, os.urandom(32), "server")                     # different TH -> different SA
    with pytest.raises(TunnelError):
        list(other.feed(client.seal(b"x")))
    reflected = SecureTunnel(k, th, "client")                             # own frame reflected back
    with pytest.raises(TunnelError):
        list(reflected.feed(client.seal(b"x")))


@pytest.mark.parametrize("length", [0, 25, 8 + 1024 + 16 + 1, 0xFFFF])
def test_invalid_frame_length(length):
    with pytest.raises(TunnelError, match="invalid frame length"):
        list(SecureTunnel(b"k" * 32, b"t" * 32).feed(struct.pack(">H", length) + b"\x00" * 30))


def test_unknown_message_type_and_payload_limits(pair):
    server, client = pair
    with pytest.raises(TunnelError, match="unknown message type"):
        list(server.feed(client.seal(b"x", 0x09)))
    with pytest.raises(ValueError):
        client.seal(b"")
    with pytest.raises(ValueError):
        client.seal(b"x" * (MAX_PAYLOAD + 1))
    client.seal(b"x" * MAX_PAYLOAD)


def test_ack_payload_matches_the_original_gateway():
    assert ack_payload("esp32-01", b"PING #5") == b"SERVER_ACK_FOR_esp32-01: PING #5"
    assert len(ack_payload("esp32-01", b"x" * 1023)) == MAX_PAYLOAD          # truncated like the original
    assert ack_payload("d", b"\xff") == "SERVER_ACK_FOR_d: �".encode()


def test_payload_preview_masks_key_like_text():
    assert payload_preview(b"PING #1") == "PING #1"
    masked = payload_preview(("k=" + "ab" * 32).encode())
    assert "abab" not in masked and "64 hex characters hidden" in masked


def test_data_handler_hides_payloads_by_default(pair, make_ctx, bus):
    server, client = pair
    sent = []
    show = {"on": False}
    handler = DataHandler(lambda: show["on"])
    ctx = make_ctx(device="esp32-01")
    for text in (b"secret reading 42", b"second"):
        (frame,) = server.feed(client.seal(text))
        ms = handler.handle(ctx, server, frame, sent.append, time.perf_counter())
        assert ms >= 0
        show["on"] = True
    assert [f.payload for f in client.feed(b"".join(sent))] == [b"SERVER_ACK_FOR_esp32-01: secret reading 42",
                                                                 b"SERVER_ACK_FOR_esp32-01: second"]
    events = bus.recent(phase=Phase.DATA_TUNNEL)
    first, second = [e for e in events if e.level == Level.DEBUG]          # one per DATA frame
    infos = [e for e in events if e.level == Level.INFO]                    # "Message from ..." (not pings)
    assert len(infos) == 2 and all("secret reading" not in str(e.to_dict()) for e in infos)
    assert first.raw is None and "secret reading" not in str(first.to_dict())
    assert first.details["rx_seq"] == 0 and first.details["rx_payload_bytes"] == 17
    assert "second" in second.raw                                          # only when switched on
    assert_no_secret_in_events(bus, server.sa.k_c2s, server.sa.k_s2c)


def test_dashboard_message_is_sent_after_the_ack_and_pings_are_marked(pair, make_ctx, bus):
    from vpn.phases.data_tunnel import TrafficLog, is_heartbeat
    server, client = pair
    sent, log = [], TrafficLog()
    handler = DataHandler(traffic=log)
    ctx = make_ctx(device="esp32-01")
    assert is_heartbeat(b"[esp32-01] STATUS_PING #12") and not is_heartbeat(b"hello STATUS_PING #1 there")
    assert handler.queue_message("esp32-01", "open valve 3") == 1 and handler.pending("esp32-01") == 1
    handler.queue_message("esp32-02", "not for this board")
    (frame,) = server.feed(client.seal(b"[esp32-01] STATUS_PING #1"))
    handler.handle(ctx, server, frame, sent.append, time.perf_counter())
    got = [f.payload for f in client.feed(b"".join(sent))]
    assert got == [b"SERVER_ACK_FOR_esp32-01: [esp32-01] STATUS_PING #1", b"open valve 3"]
    assert handler.pending("esp32-01") == 0 and handler.pending("esp32-02") == 1
    assert [(i["direction"], i["kind"]) for i in log.items()] == [
        ("to_gateway", "heartbeat"), ("to_device", "heartbeat"), ("to_device", "dashboard")]
    assert not any(e.level == Level.INFO and "Message from" in e.message for e in bus.recent(phase=Phase.DATA_TUNNEL))
