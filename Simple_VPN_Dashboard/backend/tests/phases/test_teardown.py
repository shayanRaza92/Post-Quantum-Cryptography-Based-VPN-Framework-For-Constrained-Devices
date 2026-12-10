"""Phase 5: why sessions close, the watchdog checks in their original order, close reports."""
import pytest

from vpn.core.config import GatewaySettings
from vpn.core.events import Level, Phase, Status
from vpn.phases.teardown import CloseReason, TunnelWatchdog, interrupt_socket, report_closed


class Clock:
    t = 0.0

    def __call__(self):
        return self.t


def make(registration=None, **settings):
    clock = Clock()
    state = {"reason": registration}
    wd = TunnelWatchdog(GatewaySettings(**settings), lambda: state["reason"], clock)
    return wd, clock, state


def test_idle_timeout_and_receiving_resets_it():
    wd, clock, _ = make(board_ping_interval=1.5)          # boards with automatic pings: the original 30 s
    clock.t = 29.9
    assert wd.check(0) is None
    wd.received()
    clock.t = 59.0
    assert wd.check(0) is None
    clock.t = 59.9
    assert wd.check(0)[0] is CloseReason.IDLE_TIMEOUT


def test_idle_timeout_waits_for_the_rekey_when_pings_are_off():
    wd, clock, _ = make()                                  # default: boards send only typed messages
    clock.t = 359.0
    assert wd.check(0) is None                             # quiet boards still rekey every 300 s
    clock.t = 360.0
    assert wd.check(0)[0] is CloseReason.IDLE_TIMEOUT


def test_key_age_limit():
    wd, clock, _ = make()
    assert wd.check(600.0) is None
    assert wd.check(600.1)[0] is CloseReason.KEY_EXPIRED


@pytest.mark.parametrize("reason", [CloseReason.REVOKED, CloseReason.BLOCKED])
def test_registration_is_rechecked_only_every_interval(reason):
    wd, clock, state = make()
    state["reason"] = reason
    clock.t = 4.9
    assert wd.check(0) is None                                   # not yet due
    clock.t = 5.0
    assert wd.check(0)[0] is reason
    state["reason"] = None
    clock.t = 6.0
    assert wd.check(0) is None


def test_revocation_is_checked_before_age_and_idle():
    wd, clock, state = make(CloseReason.REVOKED)
    clock.t = 100
    assert wd.check(10_000)[0] is CloseReason.REVOKED


def test_close_report(make_ctx, bus):
    report_closed(make_ctx(device="esp32-01"), CloseReason.IDLE_TIMEOUT, "nothing received for 30 s",
                  {"bytes_in": 10, "bytes_out": 20, "rekeys": 1})
    report_closed(make_ctx(device="esp32-01"), CloseReason.PEER_CLOSED)
    idle, peer = bus.recent(phase=Phase.TEARDOWN)
    assert idle.level is Level.WARNING and idle.status is Status.FAIL and idle.diagram_phase == 5
    assert idle.details["reason"] == "idle_timeout" and idle.details["bytes_out"] == 20
    assert "nothing received for 30 s" in idle.message and idle.duration_ms >= 0
    assert peer.level is Level.INFO and peer.message == "Session closed (connection closed by the device)"


@pytest.mark.skipif(__import__("sys").platform == "win32",
                    reason="Windows raises in the blocked recv instead of returning b''; the tunnel loop also polls")
def test_interrupt_wakes_a_blocked_reader(sockpair):
    import threading
    a, _ = sockpair
    got = []
    t = threading.Thread(target=lambda: got.append(a.recv(1)))
    t.start()
    interrupt_socket(a)
    t.join(2)
    assert not t.is_alive() and got == [b""]
    interrupt_socket(a)                                         # twice is harmless
