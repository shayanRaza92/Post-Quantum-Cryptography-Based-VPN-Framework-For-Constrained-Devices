import socket

import pytest

from vpn.core.events import EventBus
from vpn.phases.context import SessionContext


@pytest.fixture
def bus():
    return EventBus()


@pytest.fixture
def make_ctx(bus, registry):
    def make(suite_key="mlkem512", device=None):
        return SessionContext("test-session", ("127.0.0.1", 50000), registry.suite(suite_key), bus, device=device)
    return make


@pytest.fixture
def sockpair():
    a, b = socket.socketpair()
    yield a, b
    a.close()
    b.close()


def assert_no_secret_in_events(bus, *secrets):
    """No event (as the dashboard would receive it) contains any part of these secrets."""
    import json
    text = json.dumps([e.to_dict() for e in bus.recent(limit=100000)]).lower()
    for s in secrets:
        h = s.hex()
        for i in range(0, len(h) - 15, 8):
            assert h[i:i + 16] not in text, "secret material found in an event"
