"""Events are stored in SQLite (ids continue across restarts), filtered via /api/events, streamed over the
WebSocket (login cookie required, cross-site origins refused)."""
import pytest
from starlette.websockets import WebSocketDisconnect

from tests.api.conftest import login
from vpn.core.events import Level, Phase


def test_events_filters_and_persistence(make_api, tmp_path):
    c = login(make_api(autostart=False))
    bus = c.state.bus
    bus.emit(Phase.DEVICES, "board seen", device="esp32-01")
    bus.emit(Phase.DEVICES, "flash failed", device="esp32-02", level=Level.ERROR)
    bus.emit(Phase.BENCHMARK, "run 100%_done", level=Level.DEBUG)
    get = lambda q: c.get("/api/events" + q).json()["events"]
    assert [e["message"] for e in get("?phase=devices")] == ["board seen", "flash failed"]
    assert [e["message"] for e in get("?device=esp32-02")] == ["flash failed"]
    assert [e["message"] for e in get("?level=error&phase=devices")] == ["flash failed"]
    assert [e["message"] for e in get("?text=100%25_")] == ["run 100%_done"]
    last = get("?limit=1")[0]["id"]
    assert get(f"?after_id={last}") == []
    c.state.recorder.flush()
    first_app_last = c.state.db.max_event_id()
    c.__exit__(None, None, None)
    c2 = login(make_api(autostart=False))                       # same data dir: a restart
    assert c2.state.bus.emit(Phase.GATEWAY, "after restart").id > first_app_last
    assert c2.get("/api/events?text=board seen").json()["events"][0]["message"] == "board seen"


def test_websocket_streams_live_events(make_api):
    c = login(make_api(autostart=False))
    with c.websocket_connect("/api/ws", headers={"origin": "http://127.0.0.1:5173"}) as ws:
        c.state.bus.emit(Phase.GATEWAY, "hello over websocket")
        seen = []
        for _ in range(20):
            msg = ws.receive_json()
            seen.append(msg)
            if msg["type"] == "event" and msg["event"]["message"] == "hello over websocket":
                break
        assert any(m["type"] == "event" and m["event"]["message"] == "hello over websocket" for m in seen)


def test_websocket_refuses_cross_site_and_anonymous(make_api):
    c = login(make_api(autostart=False))
    with pytest.raises(WebSocketDisconnect) as e:
        with c.websocket_connect("/api/ws", headers={"origin": "http://evil.example"}) as ws:
            ws.receive_json()
    assert e.value.code == 4403
    c.cookies.clear()
    with pytest.raises(WebSocketDisconnect) as e:
        with c.websocket_connect("/api/ws") as ws:
            ws.receive_json()
    assert e.value.code == 4401
