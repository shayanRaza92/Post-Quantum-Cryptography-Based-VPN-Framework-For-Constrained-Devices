"""/api/overview, /api/traffic, /api/mode + /api/crypto (switch between the two modes), /api/gateway, /api/settings."""
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from vpn.algorithms.fixed_primitives import FIXED_PRIMITIVES
from vpn.core.config.originals import load_gateway_seed
from vpn.core.config.secrets import mask_ssid
from vpn.core.events import Level, Phase, Status
from vpn.core.fingerprint import fingerprint
from vpn.devices import toolchain
from vpn.phases.data_tunnel import MAX_DASHBOARD_MESSAGE

from ..deps import actor, require_admin, state

router = APIRouter(prefix="/api", tags=["control"], dependencies=[Depends(require_admin)])


# ============================================================================ overview
@router.get("/overview")
def overview(request: Request):
    st = state(request)
    cfg = st.config.get()
    sessions = st.gateway.sessions()
    registered = st.provisioner.status()
    warnings = st.db.query_events(limit=10, min_level="warning")
    return {"gateway": st.gateway.status(), "active_suite": cfg.active_suite, "pending_suite": cfg.pending_suite,
            "tunnels": len(sessions),
            "devices_connected": sorted(s["device"] for s in sessions if s.get("device")),
            "registered_devices": len(registered),
            "shared_keys": sorted({d for d, v in registered.items() for s in v.values() if s.get("shares_key_with")}),
            "blocked": [b["device_id"] for b in st.blocklist.entries()],
            "boards_on_usb": len(st.devices.scan()),
            "jobs_running": [j for j in st.jobs.list() if j["state"] == "running"],
            "wifi_configured": st.secrets.masked()["wifi_configured"],
            "toolchain": toolchain.available(), "recent_warnings": warnings}


@router.get("/traffic")
def traffic(request: Request, after: int = 0, limit: int = 100, device: Optional[str] = None):
    """The last messages through the tunnel: what they would look like WITHOUT the VPN (readable text)
    and WITH the VPN (the AES-256-GCM frame actually sent over Wi-Fi)."""
    st = state(request)
    return {"items": st.gateway.traffic(after, min(limit, 200), device), "latest_id": st.gateway.traffic_latest_id()}


class MessageBody(BaseModel):
    device: str
    text: str


def clean_message(text: str) -> str:
    """One line of printable text, at most MAX_DASHBOARD_MESSAGE characters."""
    text = (text or "").strip()
    if not text:
        raise HTTPException(400, "type a message first")
    if len(text) > MAX_DASHBOARD_MESSAGE:
        raise HTTPException(400, f"a message can be at most {MAX_DASHBOARD_MESSAGE} characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise HTTPException(400, "a message must be a single line of text")
    return text


@router.post("/traffic/send")
def send_message(body: MessageBody, request: Request, who: str = Depends(actor)):
    """Sends a typed message from the dashboard (the gateway) to a connected board, through its tunnel.
    The board prints it decrypted on its serial terminal; the traffic view shows it readable and encrypted."""
    st = state(request)
    text = clean_message(body.text)
    waiting = st.gateway.send_message(body.device, text)
    st.audit.record(who, "send_message", f"Sent a {len(text)}-character message to {body.device} through the VPN",
                    device=body.device)
    return {"device": body.device, "queued": waiting}


# ============================================================================ mode (simple switch)
class ModeBody(BaseModel):
    suite: str


@router.post("/mode")
def choose_mode(body: ModeBody, request: Request, who: str = Depends(actor)):
    """Marks a mode as pending and returns what switching to it will do (then POST /crypto/switch)."""
    st = state(request)
    pending = st.config.set_pending_suite(body.suite)
    st.audit.record(who, "select_mode", f"Mode selected: {body.suite}" + ("" if pending else " (already active)"),
                    details={"suite": body.suite})
    if not pending:
        return {"from": st.config.get().active_suite, "to": None, "plans": [], "unidentified": []}
    return switch_plan(request)


# ============================================================================ crypto configuration
class PairBody(BaseModel):
    authentication: str
    key_exchange: str


class SwitchBody(BaseModel):
    tokens: List[str] = []
    confirm: bool = False


def _gateway_key_fingerprint(st, suite) -> Optional[str]:
    try:
        alg = st.registry.authentication(suite.authentication)
        return fingerprint(alg.identity_from_seed(load_gateway_seed()).public_key)
    except Exception:
        return None


@router.get("/crypto")
def crypto(request: Request):
    st = state(request)
    reg, cfg = st.registry, st.config.get()
    algorithms = []
    for a in reg.algorithms():
        ok, why = a.availability()
        algorithms.append(dict(a.info.to_dict(), available=ok, unavailable_reason=why))
    suites = []
    for s in reg.suites():
        ok, why = reg.suite_availability(s)
        suites.append(dict(s.to_dict(), family=reg.suite_family(s).value if reg.suite_family(s) else None,
                           available=ok, unavailable_reason=why, message_sizes=reg.message_sizes(s).to_dict(),
                           gateway_key_fingerprint=_gateway_key_fingerprint(st, s),
                           active=s.key == cfg.active_suite, pending=s.key == cfg.pending_suite))
    return {"algorithms": algorithms, "suites": suites, "active_suite": cfg.active_suite,
            "pending_suite": cfg.pending_suite, "fixed": [p.to_dict() for p in FIXED_PRIMITIVES]}


@router.post("/crypto/pending")
def select_pair(body: PairBody, request: Request, who: str = Depends(actor)):
    st = state(request)
    pending = st.config.select_pair(body.authentication, body.key_exchange)
    st.audit.record(who, "select_pair", f"Pending pair: {body.authentication} + {body.key_exchange}"
                    + ("" if pending else " (already active, nothing pending)"),
                    details={"authentication": body.authentication, "key_exchange": body.key_exchange,
                             "pending_suite": pending})
    return {"pending_suite": pending, "active_suite": st.config.get().active_suite}


@router.delete("/crypto/pending")
def clear_pending(request: Request, who: str = Depends(actor)):
    st = state(request)
    st.config.clear_pending()
    st.audit.record(who, "clear_pending_pair", "Pending pair cleared")
    return {"pending_suite": None}


@router.post("/crypto/switch/plan")
def switch_plan(request: Request):
    """What 'Apply & Switch' will do: flash every identified board, then restart the gateway."""
    st = state(request)
    cfg = st.config.get()
    if not cfg.pending_suite:
        raise HTTPException(409, "select a different pair first (nothing is pending)")
    boards = st.devices.scan()
    plans = st.devices.plan_flash_all(cfg.pending_suite) if boards else {"plans": [], "unidentified": []}
    return {"from": cfg.active_suite, "to": cfg.pending_suite,
            "plans": [p.to_dict() for p in plans["plans"]], "unidentified": plans["unidentified"],
            "steps": ["flash every board below with the new firmware (one at a time; stops at the first failure)",
                      "restart the VPN gateway with the new pair",
                      "boards reconnect by themselves; register any new keys on Connected Devices"]}


@router.post("/crypto/switch")
def switch(body: SwitchBody, request: Request, who: str = Depends(actor)):
    st = state(request)
    if not body.confirm:
        raise HTTPException(400, "confirm the switch")
    cfg = st.config.get()
    if not cfg.pending_suite:
        raise HTTPException(409, "nothing is pending")
    target = cfg.pending_suite
    st.audit.record(who, "switch_pair_started", f"Switch {cfg.active_suite} -> {target} "
                    f"({len(body.tokens)} board(s) to flash)", details={"from": cfg.active_suite, "to": target,
                                                                         "boards": len(body.tokens)})

    def run(job):
        flashed = []
        if body.tokens:
            job.progress = {"step": "flashing", "boards": []}
            flashed = st.devices.flash_batch(body.tokens, who, lambda p: job.progress.update(current=p))
            job.progress["boards"] = flashed
            if any(f["status"] != "ok" for f in flashed):
                st.audit.record(who, "switch_pair_stopped", f"Switch to {target} stopped: a board failed to "
                                "flash; the gateway keeps the current pair", ok=False, details={"to": target})
                return {"switched": False, "boards": flashed}
        job.progress = {"step": "restarting gateway"}
        previous, new = st.config.apply_pending()
        status = st.gateway.restart(new)
        st.audit.record(who, "switch_pair", f"Switched {previous} -> {new}; gateway restarted",
                        details={"from": previous, "to": new, "boards_flashed": len(flashed)})
        return {"switched": True, "from": previous, "to": new, "boards": flashed, "gateway": status}
    job = st.jobs.start("switch", f"Switch to {target}", run, resources=("switch",))
    return job.to_dict()


# ============================================================================ gateway
class PayloadBody(BaseModel):
    show: bool


@router.get("/gateway")
def gateway_status(request: Request):
    st = state(request)
    return dict(st.gateway.status(), sessions=st.gateway.sessions())


@router.post("/gateway/{action}")
def gateway_action(action: str, request: Request, who: str = Depends(actor)):
    st = state(request)
    if action not in ("start", "stop", "restart"):
        raise HTTPException(404, "unknown action")
    result = getattr(st.gateway, action)()
    st.audit.record(who, f"gateway_{action}", f"Gateway {action}", details={"suite": st.config.get().active_suite})
    return result


@router.post("/gateway-payloads")
def payloads(body: PayloadBody, request: Request, who: str = Depends(actor)):
    st = state(request)
    st.gateway.set_show_payloads(body.show)
    st.audit.record(who, "show_payloads", f"Decrypted payloads {'shown' if body.show else 'hidden'} in events")
    return {"show_payloads": body.show}


# ============================================================================ settings
class WifiBody(BaseModel):
    ssid: str
    password: str


@router.get("/settings")
def settings(request: Request):
    st = state(request)
    cfg = st.config.get()
    admin = st.db.query("SELECT created, changed FROM admin WHERE id = 1")
    return {"gateway": cfg.gateway.model_dump(), "active_suite": cfg.active_suite,
            "wifi": st.secrets.masked(), "admin": admin[0] if admin else None,
            "data_dir": str(st.data_dir), "allowlists": {k: str(p) for k, p in st.allowlist_paths.items()}}


@router.put("/settings/gateway")
def update_gateway(changes: dict, request: Request, who: str = Depends(actor)):
    st = state(request)
    new = st.config.update_gateway(**changes)
    st.devices.gateway_ports = dict(new.ports)
    st.devices.board_ping_interval = new.board_ping_interval
    st.audit.record(who, "settings_gateway", f"Gateway settings changed: {', '.join(sorted(changes))}",
                    details={k: v for k, v in changes.items()})
    return {"gateway": new.model_dump(), "restart_required": True,
            "note": "Restart the gateway to apply. A new port also needs the boards re-flashed."}


@router.put("/settings/wifi")
def set_wifi(body: WifiBody, request: Request, who: str = Depends(actor)):
    st = state(request)
    st.secrets.set_wifi(body.ssid, body.password)
    st.audit.record(who, "settings_wifi", f"Wi-Fi settings changed (network {mask_ssid(body.ssid)})")
    return st.secrets.masked()


@router.delete("/settings/wifi")
def clear_wifi(request: Request, who: str = Depends(actor)):
    st = state(request)
    st.secrets.clear_wifi()
    st.audit.record(who, "settings_wifi_cleared", "Wi-Fi settings removed")
    return st.secrets.masked()
