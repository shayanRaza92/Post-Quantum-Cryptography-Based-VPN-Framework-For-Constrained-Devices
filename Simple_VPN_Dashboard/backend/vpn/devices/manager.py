"""
DeviceManager: the board workflow the dashboard drives.

  scan()                 USB ports with ESP32 bridges, plus what is known about each board
  identify(port)         reads the MAC with esptool (resets the board, writes nothing), gives the board
                         its fixed device ID
  plan_flash(port, suite)   everything the admin must confirm: port, MAC, device ID, suite, gateway IP
  flash(plan, actor)     builds from a temporary copy and flashes, with progress per board
  wait_for_key(...)      the public key the new firmware prints after boot
  provisioner            registers keys in the allowlists (see provisioning.py)
Every flash, restore and provisioning step is written to the audit log.
"""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import asdict, dataclass
from typing import Callable, Dict, List, Optional

from vpn.core.audit import AuditLog
from vpn.core.config import data_dir
from vpn.core.config.originals import load_gateway_seed
from vpn.core.config.secrets import SecretStore, mask_ssid
from vpn.core.events import EventBus, Level, Phase, Status
from vpn.core.fingerprint import fingerprint
from vpn.core.registry import AlgorithmRegistry, default_registry
from vpn.gateway.server import local_ip

from . import chip, usb
from .boards import BoardRegistry
from .flasher import Flasher, FlashResult
from .provisioning import Provisioner
from .serial_monitor import BoardObservation, SerialHub, make_masker
from .toolchain import SKETCH_DIRS


class DeviceError(RuntimeError):
    pass


@dataclass(frozen=True)
class FlashPlan:
    token: str                    # must be echoed back to confirm exactly this plan
    port: str
    mac: str
    chip: str
    device_id: str
    suite: str
    suite_name: str
    sketch: str
    gateway_ip: str
    gateway_port: int
    wifi_ssid: str                # masked
    gateway_key_fingerprint: str
    created: float

    def to_dict(self) -> dict:
        return asdict(self)


class DeviceManager:
    def __init__(self, bus: EventBus, *, registry: Optional[AlgorithmRegistry] = None,
                 secret_store: Optional[SecretStore] = None, audit: Optional[AuditLog] = None,
                 boards: Optional[BoardRegistry] = None, provisioner: Optional[Provisioner] = None,
                 gateway_ports: Optional[Dict[str, int]] = None, gateway_ip: Callable[[], str] = local_ip,
                 board_ping_interval: float = 0.0,
                 flasher: Optional[Flasher] = None, scanner: Callable[[], List[usb.UsbPort]] = usb.scan,
                 mac_reader: Callable[[str], chip.ChipInfo] = chip.read_mac):
        self.bus = bus
        self.registry = registry or default_registry()
        self.secret_store = secret_store or SecretStore()
        self.audit = audit or AuditLog(bus)
        self.boards = boards or BoardRegistry()
        self.provisioner = provisioner or Provisioner(self.registry, self.audit)
        self.gateway_ports = dict(gateway_ports or {"classical": 9000, "mlkem512": 9200})   # per mode
        self.board_ping_interval = board_ping_interval     # s between automatic pings in flashed firmware; 0 = off
        self._gateway_ip = gateway_ip
        self.flasher = flasher or Flasher(data_dir() / "backups" / "firmware")
        self._scan = scanner
        self._read_mac = mac_reader
        self.hub = SerialHub(bus, self._masker)
        self._identified: Dict[str, chip.ChipInfo] = {}       # port -> chip (until the port disappears)
        self._plans: Dict[str, FlashPlan] = {}
        self.jobs: Dict[str, dict] = {}                        # port -> flashing progress
        self._port_locks: Dict[str, threading.Lock] = {}
        self._lock = threading.Lock()
        self.identify_listen_s = 12.0

    # ------------------------------------------------------------------ helpers
    def _masker(self):
        wifi = self.secret_store.get_wifi()
        return make_masker([wifi.ssid, wifi.password] if wifi else [])

    def _port_lock(self, port: str) -> threading.Lock:
        with self._lock:
            return self._port_locks.setdefault(port, threading.Lock())

    def gateway_public_key(self, suite_key: str) -> bytes:
        alg = self.registry.authentication(self.registry.suite(suite_key).authentication)
        return alg.identity_from_seed(load_gateway_seed()).public_key

    # ------------------------------------------------------------------ detection
    def scan(self) -> List[dict]:
        ports = self._scan()
        present = {p.port for p in ports}
        for gone in set(self._identified) - present:
            self._identified.pop(gone, None)
            self.hub.stop(gone)
        out = []
        for p in ports:
            info = self._identified.get(p.port)
            obs = self.hub.observation(p.port)
            out.append({**p.to_dict(), "mac": info.mac if info else None, "chip": info.chip if info else None,
                        "device_id": self.boards.device_id(info.mac) if info else None,
                        # the ID the board prints on its serial output (known without Identify)
                        "seen_device_id": obs.device_id if obs else None,
                        "serial": obs.to_dict() if obs else None, "job": self.jobs.get(p.port)})
        return out

    def identify(self, port: str) -> dict:
        """Reads the MAC (the board restarts; nothing is written) and assigns the fixed device ID."""
        if port not in {p.port for p in self._scan()}:
            raise DeviceError(f"{port} is not a connected ESP32 port")
        lock = self._port_lock(port)
        if not lock.acquire(blocking=False):
            raise DeviceError(f"{port} is busy")
        try:
            with self.hub.pause(port):
                info = self._read_mac(port)
        except chip.ChipError as e:
            self.bus.emit(Phase.DEVICES, f"Could not read the MAC on {port}: {e}", level=Level.ERROR,
                          status=Status.FAIL, details={"port": port})
            raise DeviceError(str(e)) from None
        finally:
            lock.release()
        self._identified[port] = info
        # The MAC read restarted the board: watch it boot, so a board that already prints a device ID
        # (it runs one of the VPN firmwares) keeps that ID if no other board has it.
        since = time.time()
        monitor = self.hub.start(port)
        end = time.monotonic() + self.identify_listen_s
        while time.monotonic() < end and not (monitor.observation.device_id and
                                              (monitor.observation.last_line_at or 0) >= since):
            time.sleep(0.2)
        obs = monitor.observation if (monitor.observation.last_line_at or 0) >= since else None
        reserved = set(self.provisioner.status())             # IDs already in an allowlist
        device_id = self.boards.assign(info.mac, preferred=obs.device_id if obs else None, reserved=reserved,
                                       chip=info.chip)
        self.hub.monitor(port).device_id = device_id
        self.bus.emit(Phase.DEVICES, f"Board on {port}: {info.chip}, MAC {info.mac}, device ID {device_id}",
                      status=Status.OK, device=device_id, details={"port": port, "mac": info.mac, "chip": info.chip})
        return {"port": port, "mac": info.mac, "chip": info.chip, "device_id": device_id}

    # ------------------------------------------------------------------ flashing
    def plan_flash(self, port: str, suite_key: str) -> FlashPlan:
        info = self._identified.get(port)
        if info is None:
            raise DeviceError(f"identify the board on {port} first")
        wifi = self.secret_store.get_wifi()
        if wifi is None:
            raise DeviceError("enter the Wi-Fi name and password in Settings first")
        suite = self.registry.suite(suite_key)
        ip = self._gateway_ip()
        if ip.startswith("127."):
            raise DeviceError("could not detect the laptop's network address (is Wi-Fi on?)")
        plan = FlashPlan(secrets.token_hex(8), port, info.mac, info.chip, self.boards.device_id(info.mac), suite_key,
                         suite.name, str(SKETCH_DIRS[suite_key].relative_to(SKETCH_DIRS[suite_key].parents[1])),
                         ip, self.gateway_ports.get(suite_key, 9000), mask_ssid(wifi.ssid),
                         fingerprint(self.gateway_public_key(suite_key)), time.time())
        self._plans[plan.token] = plan
        return plan

    def flash(self, token: str, actor: str, on_progress: Optional[Callable[[dict], None]] = None) -> FlashResult:
        plan = self._plans.pop(token, None)
        if plan is None:
            raise DeviceError("unknown or already used flash plan; plan the flash again")
        if time.time() - plan.created > 600:
            raise DeviceError("the flash plan expired; plan the flash again")
        info = self._identified.get(plan.port)
        if info is None or info.mac != plan.mac:
            raise DeviceError("a different board is on this port now; identify it again")
        lock = self._port_lock(plan.port)
        if not lock.acquire(blocking=False):
            raise DeviceError(f"{plan.port} is busy")
        wifi = self.secret_store.get_wifi()
        mask = self._masker()
        self.audit.record(actor, "flash", f"Flash {plan.device_id} ({plan.port}, {plan.mac}) with {plan.suite_name}",
                          device=plan.device_id, details={"port": plan.port, "mac": plan.mac, "suite": plan.suite})
        job = self.jobs[plan.port] = {"device_id": plan.device_id, "suite": plan.suite, "stage": "build",
                                      "percent": None, "message": "", "started": time.time(), "result": None}

        def progress(stage, pct, text):
            job.update(stage=stage, message=text[:300])
            if pct is not None:
                job["percent"] = pct
            if on_progress:
                on_progress(dict(job))
            if stage in ("build", "backup", "upload", "done") and (pct is None or pct in (0.0, 100.0)) and \
                    not text.startswith(("Writing at", "Reading", "Wrote", "Read ")):
                self.bus.emit(Phase.DEVICES, f"[{plan.device_id}] {text[:300]}", level=Level.DEBUG,
                              device=plan.device_id, details={"port": plan.port, "stage": stage, "percent": pct})

        try:
            with self.hub.pause(plan.port):
                result = self.flasher.flash(port=plan.port, mac=plan.mac, suite_key=plan.suite,
                                            device_id=plan.device_id, wifi=wifi, gateway_ip=plan.gateway_ip,
                                            gateway_port=plan.gateway_port,
                                            suite_id=self.registry.suite(plan.suite).id,
                                            gateway_public_key=self.gateway_public_key(plan.suite),
                                            mask=mask, progress=progress,
                                            auto_ping_ms=int(round(self.board_ping_interval * 1000)))
            self.hub.start(plan.port, plan.device_id)              # watch the new firmware boot
        finally:
            lock.release()
        job.update(result=result.to_dict(), stage=result.stage if not result.ok else "done")
        self.audit.record(actor, "flash_result",
                          f"{plan.device_id}: {'flashed with ' + plan.suite_name if result.ok else 'flash FAILED: ' + str(result.error)}",
                          device=plan.device_id, ok=result.ok,
                          details={"port": plan.port, "mac": plan.mac, "suite": plan.suite, "stage": result.stage,
                                   "board_modified": result.board_modified, "backup": result.backup,
                                   "duration_s": result.duration_s})
        self.bus.emit(Phase.DEVICES, f"{plan.device_id} on {plan.port}: " +
                      (f"flashed with {plan.suite_name} in {result.duration_s:.0f} s" if result.ok
                       else f"flash failed at '{result.stage}': {result.error}"),
                      level=Level.INFO if result.ok else Level.ERROR, status=Status.OK if result.ok else Status.FAIL,
                      device=plan.device_id, algorithm=plan.suite_name,
                      details={"port": plan.port, "stage": result.stage, "board_modified": result.board_modified},
                      raw="\n".join(result.output_tail) if not result.ok else None)
        return result

    # ------------------------------------------------------------------ several boards
    def plan_flash_all(self, suite_key: str) -> dict:
        """A plan for EVERY connected board (the switch flashes them all). Boards that are not identified
        yet are listed separately: identify them first, then plan again."""
        plans, unidentified = [], []
        for p in self._scan():
            if p.port in self._identified:
                plans.append(self.plan_flash(p.port, suite_key))
            else:
                unidentified.append(p.port)
        return {"plans": plans, "unidentified": unidentified}

    def flash_batch(self, tokens: List[str], actor: str,
                    on_progress: Optional[Callable[[dict], None]] = None) -> List[dict]:
        """Flashes the confirmed plans one board at a time. Stops at the first failure: the boards after
        it are not touched (reported as "skipped"), and nothing is retried."""
        out, failed = [], None
        for token in tokens:
            plan = self._plans.get(token)
            label = {"port": plan.port, "device_id": plan.device_id} if plan else {"token": token}
            if failed:
                self._plans.pop(token, None)
                out.append({**label, "status": "skipped", "reason": f"stopped after {failed} failed"})
                continue
            try:
                result = self.flash(token, actor, on_progress)
            except DeviceError as e:
                out.append({**label, "status": "error", "reason": str(e)})
                failed = label.get("device_id") or label.get("token")
                continue
            out.append({**label, "status": "ok" if result.ok else "failed", "result": result.to_dict()})
            if not result.ok:
                failed = label.get("device_id")
        return out

    def wait_for_keys(self, ports: List[str], suite_key: str, since: float,
                      timeout: float = 120.0) -> Dict[str, Optional[BoardObservation]]:
        """The public key each freshly flashed board prints (None for a board that did not print it)."""
        end = time.monotonic() + timeout
        found: Dict[str, Optional[BoardObservation]] = {p: None for p in ports}
        while time.monotonic() < end and any(v is None for v in found.values()):
            for p in ports:
                if found[p] is None:
                    obs = self.hub.observation(p)
                    if obs and obs.public_key and obs.key_suite is not None and (obs.key_seen_at or 0) >= since:
                        found[p] = obs
            time.sleep(0.2)
        return found

    def restore_firmware(self, port: str, backup: str, actor: str) -> FlashResult:
        info = self._identified.get(port)
        if info is None:
            raise DeviceError(f"identify the board on {port} first")
        lock = self._port_lock(port)
        if not lock.acquire(blocking=False):
            raise DeviceError(f"{port} is busy")
        try:
            device_id = self.boards.device_id(info.mac)
            self.audit.record(actor, "restore_firmware", f"Restore {device_id} ({port}) from backup {backup}",
                              device=device_id, details={"port": port, "mac": info.mac, "backup": backup})
            with self.hub.pause(port):
                result = self.flasher.restore(port, info.mac, backup, self._masker(), lambda *a: None)
            self.audit.record(actor, "restore_firmware_result", f"{device_id}: restore "
                              f"{'done' if result.ok else 'FAILED: ' + str(result.error)}", device=device_id,
                              ok=result.ok, details={"port": port, "backup": backup})
            return result
        finally:
            lock.release()

    def provision(self, suite_key: str, device_id: str, public_key: bytes, actor: str, replace: bool = False):
        """Registers a board's key (see Provisioner.register); the board's MAC goes into the audit entry."""
        return self.provisioner.register(suite_key, device_id, public_key, actor=actor, replace=replace,
                                         board_mac=self.boards.mac_for(device_id))

    def wait_for_key(self, port: str, suite_key: str, since: float, timeout: float = 90.0) -> Optional[BoardObservation]:
        return self.hub.wait_for_key(port, suite_key, since, timeout)
