"""/api/events, /api/audit, /api/jobs and the live WebSocket /api/ws."""
import asyncio
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect

from ..deps import COOKIE, actor, require_admin, state

router = APIRouter(prefix="/api", tags=["events"])
secured = [Depends(require_admin)]


@router.get("/events", dependencies=secured)
def events(request: Request, phase: Optional[str] = None, device: Optional[str] = None,
           session_id: Optional[str] = None, algorithm: Optional[str] = None, level: Optional[str] = None,
           text: Optional[str] = None, after_id: Optional[int] = None, before_id: Optional[int] = None,
           limit: int = 200):
    st = state(request)
    st.recorder.flush(timeout=1.0)
    phases = [p for p in phase.split(",") if p] if phase else None
    return {"events": st.db.query_events(limit=limit, phase=phases, device=device, session_id=session_id,
                                         algorithm=algorithm, min_level=level, text=text, after_id=after_id,
                                         before_id=before_id), "last_id": st.bus.last_id}


@router.get("/audit", dependencies=secured)
def audit(request: Request, limit: int = 500, action: Optional[str] = None, device: Optional[str] = None):
    return {"entries": state(request).audit.entries(limit, action, device)}


@router.get("/jobs", dependencies=secured)
def jobs(request: Request):
    return {"jobs": state(request).jobs.list()}


@router.get("/jobs/{job_id}", dependencies=secured)
def job(job_id: str, request: Request):
    j = state(request).jobs.get(job_id)
    if j is None:
        raise HTTPException(404, "unknown job")
    return j.to_dict()


@router.post("/jobs/{job_id}/cancel")
def cancel(job_id: str, request: Request, who: str = Depends(actor)):
    st = state(request)
    j = st.jobs.get(job_id)
    if j is None:
        raise HTTPException(404, "unknown job")
    j.cancel.set()
    st.audit.record(who, "cancel_job", f"Cancel requested: {j.title}", details={"job": job_id})
    return j.to_dict()


@router.websocket("/ws")
async def ws(websocket: WebSocket, after_id: Optional[int] = None):
    """Live stream: {"type": "event", "event": {...}} for every event, and every 2 s a
    {"type": "status", ...} snapshot (gateway, sessions, jobs). Needs the login cookie; browsers must
    come from an allowed origin (no cross-site WebSocket)."""
    st = websocket.app.state.vpn
    origin = websocket.headers.get("origin")
    token = websocket.cookies.get(COOKIE)
    await websocket.accept()                  # accept first so the page receives the close reason
    if origin is not None and origin not in st.options.allowed_origins:
        await websocket.close(code=4403, reason="origin not allowed")
        return
    if st.auth.session(token) is None:
        await websocket.close(code=4401, reason="log in first")
        return
    sub = st.bus.subscribe_async(maxsize=2000)
    try:
        if after_id is not None:
            st.recorder.flush(timeout=1.0)
            for e in st.db.query_events(after_id=after_id, limit=1000):
                await websocket.send_json({"type": "event", "event": e})
        last_status = last_auth = 0.0
        while True:
            try:
                event = await asyncio.wait_for(sub.get(), timeout=0.5)
                await websocket.send_json({"type": "event", "event": event.to_dict()})
            except asyncio.TimeoutError:
                pass
            now = time.monotonic()
            if now - last_auth > 30:
                last_auth = now
                if st.auth.session(token) is None:
                    await websocket.close(code=4401)
                    return
            if now - last_status > 2:
                last_status = now
                await websocket.send_json({"type": "status", "gateway": st.gateway.status(),
                                           "sessions": st.gateway.sessions(),
                                           "jobs": [j for j in st.jobs.list() if j["state"] == "running"],
                                           "dropped": sub.dropped})
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        sub.close()
