"""/api/devices (connected devices, disconnect, block), /api/sessions, /api/boards (USB boards, flashing,
serial output, provisioning), /api/allowlists (backups, restore)."""
import re
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from vpn.core.fingerprint import fingerprint
from vpn.devices import toolchain
from vpn.phases.teardown import CloseReason

from ..deps import actor, require_admin, state

router = APIRouter(prefix="/api", tags=["devices"], dependencies=[Depends(require_admin)])


def _device_rows(st) -> List[dict]:
    """One row per device ID: live session (if any), USB board (if any), registration, block state."""
    sessions = {s["device"]: s for s in st.gateway.sessions() if s.get("device")}
    scanned = st.devices.scan()
    boards = {b["seen_device_id"]: b for b in scanned if b.get("seen_device_id")}
    boards.update({b["device_id"]: b for b in scanned if b.get("device_id")})   # Identify wins
    registered = st.provisioner.status()
    blocked = {b["device_id"]: b for b in st.blocklist.entries()}
    known = st.devices.boards.boards()
    mac_by_id = {v["device_id"]: m for m, v in known.items()}
    rows = []
    for device_id in sorted(set(sessions) | set(boards) | set(registered) | set(blocked) | set(mac_by_id)):
        s, b = sessions.get(device_id), boards.get(device_id)
        reg = registered.get(device_id, {})
        rows.append({
            "device_id": device_id, "online": s is not None,
            "ip": s["ip"] if s else None, "usb_port": b["port"] if b else None, "mac": mac_by_id.get(device_id),
            "session_id": s["session_id"] if s else None, "spi": s["spi"] if s else None,
            "epoch": s["epoch"] if s else None, "suite": s["suite"] if s else None,
            "connected_since": s["connected_since"] if s else None,
            "bytes_in": s["bytes_in"] if s else None, "bytes_out": s["bytes_out"] if s else None,
            "processing_ms_last": s["last_processing_ms"] if s else None,
            "processing_ms_avg": s["avg_processing_ms"] if s else None,
            "handshake_gateway_ms": s["handshake_gateway_ms"] if s else None,
            "rekeys": s["rekeys"] if s else None, "last_rekey_at": s["last_rekey_at"] if s else None,
            "registered": {k: v["fingerprint"] for k, v in reg.items()},
            "shares_key_with": sorted({x for v in reg.values() for x in v["shares_key_with"]}),
            "blocked": device_id in blocked, "board_firmware": (b.get("serial") or {}).get("firmware") if b else None,
        })
    return rows


@router.get("/devices")
def devices(request: Request):
    st = state(request)
    rows = _device_rows(st)
    return {"devices": rows, "active_suite": st.config.get().active_suite,
            "shared_key_groups": sorted({tuple(sorted([r["device_id"], *r["shares_key_with"]]))
                                         for r in rows if r["shares_key_with"]}),
            "blocked": st.blocklist.entries()}


@router.post("/devices/{device_id}/disconnect")
def disconnect(device_id: str, request: Request, who: str = Depends(actor)):
    st = state(request)
    ok = st.gateway.disconnect(device_id, CloseReason.ADMIN_DISCONNECT)
    if not ok:
        raise HTTPException(404, f"{device_id} has no live tunnel")
    st.audit.record(who, "disconnect", f"Disconnected {device_id}", device=device_id)
    return {"disconnected": device_id}


class BlockBody(BaseModel):
    reason: str = ""


@router.post("/devices/{device_id}/block")
def block(device_id: str, body: BlockBody, request: Request, who: str = Depends(actor)):
    st = state(request)
    st.blocklist.block(device_id, who, body.reason)
    was_online = st.gateway.disconnect(device_id, CloseReason.BLOCKED)
    fps = {k: v["fingerprint"] for k, v in st.provisioner.status().get(device_id, {}).items()}
    st.audit.record(who, "block", f"Blocked {device_id}" + (" (tunnel closed)" if was_online else ""),
                    device=device_id, details={"reason": body.reason[:200], "fingerprints": fps})
    return {"blocked": device_id, "tunnel_closed": was_online}


@router.post("/devices/{device_id}/unblock")
def unblock(device_id: str, request: Request, who: str = Depends(actor)):
    st = state(request)
    if not st.blocklist.unblock(device_id):
        raise HTTPException(404, f"{device_id} is not blocked")
    st.audit.record(who, "unblock", f"Unblocked {device_id}", device=device_id)
    return {"unblocked": device_id}


@router.get("/sessions")
def recent_sessions(request: Request, limit: int = 100, device: Optional[str] = None):
    """Recent sessions from the event log (newest first), with how each one ended."""
    st = state(request)
    st.recorder.flush(timeout=1.0)
    live = {s["session_id"]: s for s in st.gateway.sessions()}
    rows = st.db.query(
        "SELECT session_id, MIN(ts) AS started, MAX(ts) AS last, MAX(device) AS device, "
        "MAX(CASE WHEN phase = 'handshake' THEN algorithm END) AS suite, "
        "MAX(CASE WHEN phase = 'handshake' AND message LIKE 'Mutual authentication%' THEN 1 ELSE 0 END) AS authenticated, "
        "MAX(CASE WHEN phase = 'teardown' THEN json_extract(details, '$.reason') END) AS close_reason, "
        "MAX(CASE WHEN phase = 'connection' THEN json_extract(details, '$.ip') END) AS ip, "
        "COUNT(*) AS events, MAX(id) AS last_id FROM events WHERE session_id IS NOT NULL "
        + ("AND session_id IN (SELECT session_id FROM events WHERE device = ?) " if device else "")
        + "GROUP BY session_id ORDER BY last_id DESC LIMIT ?", ([device] if device else []) + [min(limit, 1000)])
    for r in rows:
        r["authenticated"] = bool(r["authenticated"])
        r["live"] = r["session_id"] in live
    return {"sessions": rows}


@router.get("/sessions/{session_id}")
def session_details(session_id: str, request: Request):
    st = state(request)
    st.recorder.flush(timeout=1.0)
    events = st.db.query_events(session_id=session_id, limit=2000)
    live = st.gateway.session(session_id)
    if live is None and not events:
        raise HTTPException(404, "unknown session")
    return {"session_id": session_id, "live": live, "events": events}


# ============================================================================ USB boards
class PortBody(BaseModel):
    port: str


class MonitorBody(BaseModel):
    port: str
    on: bool = True


class FlashPlanBody(BaseModel):
    port: str
    suite: str


class TokensBody(BaseModel):
    tokens: List[str]


class RestoreFirmwareBody(BaseModel):
    port: str
    backup: str


class ReassignBody(BaseModel):
    mac: str
    device_id: str


class ProvisionPlanBody(BaseModel):
    port: str
    suite: str


class ProvisionBody(BaseModel):
    port: str
    suite: str
    fingerprint: str
    replace: bool = False


@router.get("/boards")
def boards(request: Request):
    st = state(request)
    return {"boards": st.devices.scan(), "known": st.devices.boards.boards(), "toolchain": toolchain.available(),
            "jobs": st.devices.jobs}


@router.post("/boards/identify")
def identify(body: PortBody, request: Request, who: str = Depends(actor)):
    st = state(request)
    out = st.devices.identify(body.port)
    st.audit.record(who, "identify_board", f"Identified {out['device_id']} on {body.port}", device=out["device_id"],
                    details={"port": body.port, "mac": out["mac"]})
    return out


@router.post("/boards/monitor")
def monitor(body: MonitorBody, request: Request):
    st = state(request)
    if body.port not in {b["port"] for b in st.devices.scan()}:
        raise HTTPException(404, "no ESP32 board on that port")
    if body.on:
        m = st.devices.hub.start(body.port)
        return {"port": body.port, "monitoring": True, "error": m.error}
    st.devices.hub.stop(body.port)
    return {"port": body.port, "monitoring": False}


@router.get("/boards/serial")
def serial_lines(port: str, request: Request, after: int = 0, limit: int = 500):
    st = state(request)
    obs = st.devices.hub.observation(port)
    return {"port": port, "lines": st.devices.hub.lines(port, after, min(limit, 2000)),
            "observation": obs.to_dict() if obs else None,
            "monitoring": st.devices.hub.monitor(port).running if obs else False}


class SerialWriteBody(BaseModel):
    port: str
    text: str


@router.post("/boards/serial/write")
def serial_write(body: SerialWriteBody, request: Request, who: str = Depends(actor)):
    """Types a line into a USB board's serial terminal. Firmware that reads its serial input sends the
    line through the VPN tunnel to the gateway (as the board's next message)."""
    from .control import clean_message
    st = state(request)
    text = clean_message(body.text)
    try:
        st.devices.hub.monitor(body.port).write_line(text)
    except (OSError, ValueError) as e:           # SerialException is an OSError: port closed, unplugged
        raise HTTPException(409, str(e)) from None
    st.audit.record(who, "serial_write", f"Typed a {len(text)}-character line on {body.port}",
                    details={"port": body.port})
    return {"port": body.port, "sent": True}


@router.post("/boards/flash/plan")
def flash_plan(body: FlashPlanBody, request: Request):
    return state(request).devices.plan_flash(body.port, body.suite).to_dict()


@router.post("/boards/flash")
def flash(body: TokensBody, request: Request, who: str = Depends(actor)):
    st = state(request)
    plans = [st.devices._plans.get(t) for t in body.tokens]
    if not body.tokens or None in plans:
        raise HTTPException(400, "unknown or expired flash plan")
    ports = tuple(f"port:{p.port}" for p in plans)
    job = st.jobs.start("flash", f"Flash {', '.join(p.device_id for p in plans)}",
                        lambda j: st.devices.flash_batch(body.tokens, who, lambda p: j.progress.update(p)),
                        resources=ports)
    return job.to_dict()


@router.get("/boards/backups")
def firmware_backups(mac: str, request: Request):
    return {"mac": mac, "backups": state(request).devices.flasher.backups_for(mac)}


@router.post("/boards/restore")
def restore_firmware(body: RestoreFirmwareBody, request: Request, who: str = Depends(actor)):
    st = state(request)
    job = st.jobs.start("flash", f"Restore firmware on {body.port}",
                        lambda j: st.devices.restore_firmware(body.port, body.backup, who).to_dict(),
                        resources=(f"port:{body.port}",))
    return job.to_dict()


@router.post("/boards/reassign")
def reassign(body: ReassignBody, request: Request, who: str = Depends(actor)):
    st = state(request)
    old = st.devices.boards.device_id(body.mac)
    new = st.devices.boards.reassign(body.mac, body.device_id)
    st.audit.record(who, "reassign_board_id", f"Board {body.mac}: {old} -> {new}", device=new,
                    details={"mac": body.mac, "previous": old})
    return {"mac": body.mac, "device_id": new}


def _observed_key(st, port: str, suite: str):
    obs = st.devices.hub.observation(port)
    if not obs or not obs.public_key or obs.key_suite is None:
        raise HTTPException(409, f"no public key seen on {port} yet: wait until the board prints its key "
                                 "(it does after every restart; flashing restarts it)")
    info = st.devices._identified.get(port)
    device_id = st.devices.boards.device_id(info.mac) if info else obs.device_id
    if obs.device_id and device_id and obs.device_id != device_id:
        raise HTTPException(409, f"the board prints device ID {obs.device_id}, but this board is {device_id}: "
                                 "flash it first")
    return device_id or obs.device_id, obs


@router.post("/boards/provision/plan")
def provision_plan(body: ProvisionPlanBody, request: Request):
    st = state(request)
    device_id, obs = _observed_key(st, body.port, body.suite)
    plan = st.provisioner.plan(body.suite, device_id, obs.public_key)
    return dict(plan.to_dict(), port=body.port, ip=obs.ip)


@router.post("/boards/provision")
def provision(body: ProvisionBody, request: Request, who: str = Depends(actor)):
    st = state(request)
    device_id, obs = _observed_key(st, body.port, body.suite)
    if fingerprint(obs.public_key) != body.fingerprint:
        raise HTTPException(409, "the key changed since you confirmed it; review the plan again")
    return st.devices.provision(body.suite, device_id, obs.public_key, who, replace=body.replace).to_dict()


class RegisterBody(BaseModel):
    port: str
    fingerprint: str
    replace: bool = False


@router.post("/boards/register/plan")
def register_plan(body: PortBody, request: Request):
    """Both modes use the board's one Ed25519 key: it is registered in both allowlists at once."""
    st = state(request)
    device_id, obs = _observed_key(st, body.port, "")
    plans = [st.provisioner.plan(s, device_id, obs.public_key).to_dict() for s in st.provisioner.files]
    return {"port": body.port, "device_id": device_id, "ip": obs.ip, "fingerprint": fingerprint(obs.public_key),
            "plans": plans, "allowed": all(p["allowed"] for p in plans),
            "needs_replace": any(p["action"] == "replace" for p in plans)}


@router.post("/boards/register")
def register(body: RegisterBody, request: Request, who: str = Depends(actor)):
    st = state(request)
    device_id, obs = _observed_key(st, body.port, "")
    if fingerprint(obs.public_key) != body.fingerprint:
        raise HTTPException(409, "the key changed since you confirmed it; review it again")
    for s in st.provisioner.files:               # refuse before writing anything
        plan = st.provisioner.plan(s, device_id, obs.public_key)
        if not plan.allowed:
            raise HTTPException(409, f"the same key is already registered for {', '.join(plan.duplicate_of)}")
        if plan.action == "replace" and not body.replace:
            raise HTTPException(409, f"{device_id} is already registered with another key; confirm replacing it")
    done = [st.devices.provision(s, device_id, obs.public_key, who, replace=body.replace).to_dict()
            for s in st.provisioner.files]
    return {"device_id": device_id, "fingerprint": body.fingerprint, "results": done}


# ============================================================================ registered devices (by hand)
_ID_RE = re.compile(r"[a-zA-Z0-9_-]{1,16}")


def _parse_device_id(raw: str) -> str:
    device_id = (raw or "").strip()
    if not _ID_RE.fullmatch(device_id):
        raise HTTPException(400, "device ID: 1-16 characters, letters, digits, '-' or '_' (as in the firmware's config.h)")
    return device_id


def _parse_public_key(raw: str) -> bytes:
    """Hex public key as the board prints it. Also accepts the whole serial line
    ("Device Public Key : ab12..."), spaces, colons and a 0x prefix."""
    text = (raw or "").strip()
    if "key" in text.lower():                       # "Device Public Key : <hex>" -> "<hex>"
        text = text[text.lower().rindex("key") + 3:]
    text = re.sub(r"[\s:]", "", text)
    if text.lower().startswith("0x"):
        text = text[2:]
    if not re.fullmatch(r"[0-9A-Fa-f]+", text or "-"):
        raise HTTPException(400, "public key: paste the hex key the board prints after 'Device Public Key :'")
    if len(text) != 64:
        raise HTTPException(400, f"public key: an Ed25519 key is 64 hex characters (32 bytes), got {len(text)}")
    return bytes.fromhex(text)


class ManualKeyBody(BaseModel):
    device_id: str
    public_key: str


class ManualRegisterBody(ManualKeyBody):
    fingerprint: str
    replace: bool = False


def _manual_plans(st, device_id: str, key: bytes) -> dict:
    plans = [st.provisioner.plan(s, device_id, key).to_dict() for s in st.provisioner.files]
    return {"device_id": device_id, "fingerprint": fingerprint(key), "plans": plans,
            "allowed": all(p["allowed"] for p in plans),
            "needs_replace": any(p["action"] == "replace" for p in plans),
            "unchanged": all(p["action"] == "unchanged" for p in plans)}


@router.post("/registered/plan")
def manual_register_plan(body: ManualKeyBody, request: Request):
    """What registering this device ID + key would do in each mode's allowlist (nothing is written)."""
    st = state(request)
    return _manual_plans(st, _parse_device_id(body.device_id), _parse_public_key(body.public_key))


@router.post("/registered")
def manual_register(body: ManualRegisterBody, request: Request, who: str = Depends(actor)):
    """Registers a device by ID and public key in BOTH allowlists (both firmwares use the same Ed25519 key)."""
    st = state(request)
    device_id, key = _parse_device_id(body.device_id), _parse_public_key(body.public_key)
    if fingerprint(key) != body.fingerprint:
        raise HTTPException(409, "the key changed since you reviewed it; review it again")
    plan = _manual_plans(st, device_id, key)
    if not plan["allowed"]:
        others = sorted({d for p in plan["plans"] for d in p["duplicate_of"]})
        raise HTTPException(409, f"the same key is already registered for {', '.join(others)}")
    if plan["needs_replace"] and not body.replace:
        raise HTTPException(409, f"{device_id} is already registered with another key; confirm replacing it")
    results = [st.devices.provision(s, device_id, key, who, replace=body.replace).to_dict()
               for s in st.provisioner.files]
    if plan["needs_replace"]:                    # the old key must not keep a live tunnel
        st.gateway.disconnect(device_id, CloseReason.ADMIN_DISCONNECT)
    return {"device_id": device_id, "fingerprint": plan["fingerprint"], "results": results}


@router.delete("/registered/{device_id}")
def manual_unregister(device_id: str, request: Request, who: str = Depends(actor)):
    """Removes the device from every allowlist it is in and closes its tunnel if it is connected."""
    st = state(request)
    removed = [s for s, f in st.provisioner.files.items() if device_id in f.read()]
    if not removed:
        raise HTTPException(404, f"{device_id} is not registered")
    for s in removed:
        st.provisioner.unregister(s, device_id, actor=who)
    disconnected = st.gateway.disconnect(device_id, CloseReason.ADMIN_DISCONNECT)
    return {"removed": device_id, "suites": removed, "disconnected": bool(disconnected)}


# ============================================================================ allowlist files
class RestoreBody(BaseModel):
    name: str


@router.get("/allowlists")
def allowlists(request: Request):
    st = state(request)
    status = st.provisioner.status()
    out = {}
    for suite, f in st.provisioner.files.items():
        out[suite] = {"path": str(f.path), "backups": f.backups(),
                      "devices": [{"device_id": d, **v[suite]} for d, v in sorted(status.items()) if suite in v]}
    return out


@router.post("/allowlists/{suite}/restore")
def restore_allowlist(suite: str, body: RestoreBody, request: Request, who: str = Depends(actor)):
    st = state(request)
    if suite not in st.provisioner.files:
        raise HTTPException(404, "unknown suite")
    st.provisioner.restore(suite, body.name, actor=who)
    return {"restored": body.name, "suite": suite}


@router.delete("/allowlists/{suite}/{device_id}")
def unregister(suite: str, device_id: str, request: Request, who: str = Depends(actor)):
    st = state(request)
    if suite not in st.provisioner.files:
        raise HTTPException(404, "unknown suite")
    st.provisioner.unregister(suite, device_id, actor=who)
    return {"removed": device_id, "suite": suite}
