import asyncio
import threading

import pytest

from vpn.core.events import Event, EventBus, Level, Phase, SecretLeakError, Status
from vpn.core.fingerprint import fingerprint

KEY = bytes(range(32))


# ============================================================================ Event
def test_event_fields_and_dict():
    e = Event(phase="handshake", message="MSG 2 sent", level="info", status="ok", device="esp32-01",
              session_id="s1", algorithm="ML-DSA-44", duration_ms=1, bytes=3220, details={"msg": 2})
    d = e.to_dict()
    assert e.phase is Phase.HANDSHAKE and e.level is Level.INFO and e.status is Status.OK
    assert d["phase"] == "handshake" and d["diagram_phase"] == 1 and d["bytes"] == 3220
    assert d["duration_ms"] == 1.0 and d["time"].endswith("+00:00")
    assert set(d) == {"id", "ts", "time", "phase", "diagram_phase", "level", "status", "device", "session_id",
                      "algorithm", "duration_ms", "bytes", "message", "details", "raw"}


@pytest.mark.parametrize("phase,number", [(Phase.CONNECTION, 0), (Phase.AUTHENTICATION, 1), (Phase.KEY_EXCHANGE, 1),
                                          (Phase.SECURITY_ASSOCIATION, 2), (Phase.DATA_TUNNEL, 3),
                                          (Phase.REKEYING, 4), (Phase.TEARDOWN, 5), (Phase.BENCHMARK, None)])
def test_diagram_phase_numbers(phase, number):
    assert Event(phase=phase, message="x").diagram_phase == number


@pytest.mark.parametrize("details", [
    {"key": KEY},
    {"nested": {"deeper": [1, bytearray(KEY)]}},
    {"view": memoryview(KEY)},
])
def test_raw_bytes_are_refused_anywhere(details):
    with pytest.raises(SecretLeakError):
        Event(phase=Phase.KEY_EXCHANGE, message="x", details=details)


@pytest.mark.parametrize("field", ["message", "device", "algorithm", "session_id", "raw"])
def test_long_hex_is_refused_in_text(field):
    kwargs = {"phase": Phase.KEY_EXCHANGE, "message": "x", field: f"K_session = {KEY.hex()}"}
    with pytest.raises(SecretLeakError):
        Event(**kwargs)


def test_long_hex_is_refused_in_details():
    with pytest.raises(SecretLeakError):
        Event(phase=Phase.KEY_EXCHANGE, message="x", details={"k": KEY.hex().upper()})


def test_fingerprints_and_short_hex_are_allowed():
    e = Event(phase=Phase.SECURITY_ASSOCIATION, message="SA installed SPI 0x1A2B3C4D",
              details={"k_c2s": fingerprint(KEY), "spi": "0x1A2B3C4D", "nonce_preview": KEY[:8].hex()})
    assert e.details["k_c2s"].startswith("SHA256:")


def test_bytes_field_is_a_size_not_data():
    with pytest.raises(TypeError):
        Event(phase=Phase.HANDSHAKE, message="x", bytes=KEY)
    with pytest.raises(TypeError):
        Event(phase=Phase.HANDSHAKE, message="x", bytes=-1)
    with pytest.raises(TypeError):
        Event(phase=Phase.HANDSHAKE, message="x", bytes=True)


def test_details_are_copied_and_cleaned():
    src = {"a": [1, 2], "f": float("nan"), "level": Level.ERROR}
    e = Event(phase=Phase.GATEWAY, message="x", details=src)
    src["a"].append(3)
    assert e.details == {"a": [1, 2], "f": None, "level": "error"}


def test_unsupported_detail_types_are_refused():
    with pytest.raises(TypeError):
        Event(phase=Phase.GATEWAY, message="x", details={"o": object()})
    with pytest.raises(TypeError):
        Event(phase=Phase.GATEWAY, message="x", details={1: "non-string key"})


def test_message_rules():
    with pytest.raises(ValueError):
        Event(phase=Phase.GATEWAY, message="")
    assert len(Event(phase=Phase.GATEWAY, message="m" * 2000).message) == 500


def test_invalid_enums():
    with pytest.raises(ValueError):
        Event(phase="not-a-phase", message="x")
    with pytest.raises(ValueError):
        Event(phase=Phase.GATEWAY, message="x", level="loud")


# ============================================================================ EventBus
def test_ids_are_sequential_and_history_is_bounded():
    bus = EventBus(history=3)
    ids = [bus.emit(Phase.GATEWAY, f"e{i}").id for i in range(5)]
    assert ids == [1, 2, 3, 4, 5] and bus.last_id == 5
    assert [e.message for e in bus.recent()] == ["e2", "e3", "e4"]


def test_recent_filters():
    bus = EventBus()
    bus.emit(Phase.HANDSHAKE, "hello from one", device="esp32-01", algorithm="ML-DSA-44")
    bus.emit(Phase.HANDSHAKE, "verify failed", device="esp32-02", level=Level.ERROR, status=Status.FAIL)
    bus.emit(Phase.DATA_TUNNEL, "frame", device="esp32-01", level=Level.DEBUG, raw="raw serial TEXT")
    bus.emit(Phase.REKEYING, "rekey", device="esp32-01", session_id="s9", level=Level.WARNING)
    msgs = lambda **kw: [e.message for e in bus.recent(**kw)]                    # noqa: E731
    assert msgs(device="esp32-01") == ["hello from one", "frame", "rekey"]
    assert msgs(phase=[Phase.HANDSHAKE]) == ["hello from one", "verify failed"]
    assert msgs(min_level=Level.WARNING) == ["verify failed", "rekey"]
    assert msgs(algorithm="ML-DSA-44") == ["hello from one"]
    assert msgs(session_id="s9") == ["rekey"]
    assert msgs(text="raw serial text") == ["frame"]                               # searches raw too
    assert msgs(after_id=2) == ["frame", "rekey"]
    assert msgs(limit=2) == ["frame", "rekey"]                                     # newest, oldest first


def test_callbacks_unsubscribe_and_failures_are_contained():
    bus = EventBus()
    got = []
    bus.subscribe(lambda e: 1 / 0)                                                 # broken subscriber
    unsubscribe = bus.subscribe(got.append)
    bus.emit(Phase.GATEWAY, "one")
    unsubscribe()
    bus.emit(Phase.GATEWAY, "two")
    assert [e.message for e in got] == ["one"]


def test_publish_from_many_threads():
    bus = EventBus(history=10_000)
    seen = []
    lock = threading.Lock()

    def collect(e):
        with lock:
            seen.append(e.id)
    bus.subscribe(collect)

    def worker(n):
        for i in range(500):
            bus.emit(Phase.DATA_TUNNEL, f"t{n} m{i}", device=f"esp32-{n:02d}")
    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(seen) == list(range(1, 4001))
    assert len({e.id for e in bus.recent(limit=10_000)}) == 4000


def test_async_subscriber_gets_events_from_other_threads_in_order():
    async def main():
        bus = EventBus()
        sub = bus.subscribe_async()
        t = threading.Thread(target=lambda: [bus.emit(Phase.HANDSHAKE, f"m{i}") for i in range(50)])
        t.start()
        got = [(await asyncio.wait_for(sub.get(), 2)).message for _ in range(50)]
        t.join()
        sub.close()
        bus.emit(Phase.HANDSHAKE, "after close")
        await asyncio.sleep(0.01)
        return got, sub
    got, sub = asyncio.run(main())
    assert got == [f"m{i}" for i in range(50)]
    assert sub._queue.empty()


def test_slow_async_subscriber_drops_oldest_and_never_blocks():
    async def main():
        bus = EventBus()
        sub = bus.subscribe_async(maxsize=5)
        for i in range(20):
            bus.emit(Phase.DATA_TUNNEL, f"m{i}")
        await asyncio.sleep(0.01)                                    # let call_soon_threadsafe run
        return [sub._queue.get_nowait().message for _ in range(sub._queue.qsize())], sub.dropped
    kept, dropped = asyncio.run(main())
    assert kept == [f"m{i}" for i in range(15, 20)] and dropped == 15


def test_subscriber_with_closed_loop_is_removed():
    bus = EventBus()

    async def make():
        return bus.subscribe_async()
    loop = asyncio.new_event_loop()
    sub = loop.run_until_complete(make())
    loop.close()
    bus.emit(Phase.GATEWAY, "x")                                      # must not raise
    assert sub.closed and sub not in bus._async
