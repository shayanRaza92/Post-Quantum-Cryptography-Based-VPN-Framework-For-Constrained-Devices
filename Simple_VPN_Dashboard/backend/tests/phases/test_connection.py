"""Phase 0: rate limit, handshake slots, deadline reads (same rules as laptop_server/server.py)."""
import threading
import time

import pytest

from vpn.core.config import GatewaySettings
from vpn.core.events import Phase
from vpn.phases.connection import ConnectionGuard, recv_exact
from vpn.phases.connection import guard as guard_module


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def clock(monkeypatch):
    c = FakeClock()
    monkeypatch.setattr(guard_module.time, "monotonic", c)
    return c


def test_rate_limit_is_a_sliding_window_per_ip(bus, clock):
    g = ConnectionGuard(GatewaySettings(), bus)            # 5 per IP per 10 s, 2 handshakes per IP
    for _ in range(5):
        g.admit("10.0.0.1", 1).release()
    assert g.admit("10.0.0.1", 1) is None                   # 6th within the window
    assert g.admit("10.0.0.2", 1) is not None               # other IPs are not affected
    clock.t += 10.0
    assert g.admit("10.0.0.1", 1) is not None               # window passed
    ev = bus.recent(phase=Phase.CONNECTION)
    assert any(e.details.get("reason") == "rate_limit" for e in ev)


def test_rate_limit_history_is_pruned(bus, clock):
    g = ConnectionGuard(GatewaySettings(), bus)
    for i in range(100):
        g.admit(f"10.0.1.{i}", 1).release()
    clock.t += 11
    g.admit("10.0.0.9", 1)
    assert list(g._ip_history) == ["10.0.0.9"]


def test_per_ip_and_global_handshake_limits(bus, clock):
    g = ConnectionGuard(GatewaySettings(max_concurrent_handshakes=3, max_handshakes_per_ip=2,
                                        rate_limit_max_per_ip=100), bus)
    a1, a2 = g.admit("10.0.0.1", 1), g.admit("10.0.0.1", 2)
    assert g.admit("10.0.0.1", 3) is None                   # per-IP limit
    b1 = g.admit("10.0.0.2", 1)
    assert g.admit("10.0.0.3", 1) is None                   # global limit
    assert g.active_handshakes == 3
    a1.release()
    assert g.admit("10.0.0.3", 1) is not None
    for s in (a2, b1):
        s.release()
    reasons = [e.details["limit"] for e in bus.recent(phase=Phase.CONNECTION) if e.details.get("reason") == "busy"]
    assert any("per-IP" in r for r in reasons) and any("global" in r for r in reasons)


def test_slot_release_is_idempotent(bus):
    g = ConnectionGuard(GatewaySettings(), bus)
    slot = g.admit("10.0.0.1", 1)
    for _ in range(3):
        slot.release()
    assert g.active_handshakes == 0 and g._ip_handshakes == {}


def test_slot_release_is_thread_safe(bus):
    g = ConnectionGuard(GatewaySettings(rate_limit_max_per_ip=1000), bus)
    slot = g.admit("10.0.0.1", 1)
    threads = [threading.Thread(target=slot.release) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert g.active_handshakes == 0


def test_recv_exact_reads_across_chunks(sockpair):
    a, b = sockpair
    b.sendall(b"abc")
    threading.Timer(0.05, lambda: b.sendall(b"defg")).start()
    assert recv_exact(a, 7, time.monotonic() + 2) == b"abcdefg"


def test_recv_exact_returns_none_on_close_and_deadline(sockpair):
    a, b = sockpair
    t0 = time.monotonic()
    assert recv_exact(a, 4, time.monotonic() + 0.3) is None          # nothing sent: deadline
    assert 0.25 < time.monotonic() - t0 < 2
    assert recv_exact(a, 4, time.monotonic() - 1) is None             # deadline already passed
    b.sendall(b"ab")
    b.close()
    assert recv_exact(a, 4, time.monotonic() + 2) is None             # peer closed mid-message
