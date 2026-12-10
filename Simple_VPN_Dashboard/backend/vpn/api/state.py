"""Everything the API works with, built once per app. All paths come from one data directory, so tests
(and a second installation) can run in isolation."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Optional

from vpn.core.audit import AuditLog
from vpn.core.blocklist import BlockList
from vpn.core.config import ORIGINAL_GATEWAY_DIRS, data_dir
from vpn.core.config.secrets import SecretStore
from vpn.core.config.store import ConfigStore
from vpn.core.db import Database, EventRecorder
from vpn.core.events import EventBus, Level, Phase, Status
from vpn.core.jobs import JobManager
from vpn.core.registry import default_registry
from vpn.devices.allowlist_files import AllowlistFile
from vpn.devices.boards import BoardRegistry
from vpn.devices.flasher import Flasher
from vpn.devices.manager import DeviceManager
from vpn.devices.provisioning import ALLOWLIST_NAME, Provisioner
from vpn.gateway.controller import GatewayController
from vpn.gateway.server import GatewayError

from .auth import Auth

DEFAULT_ORIGINS = ("http://127.0.0.1:5173", "http://localhost:5173")


@dataclass
class AppOptions:
    data_dir: Optional[Path] = None
    allowlist_paths: Optional[Dict[str, Path]] = None       # default: the original laptop_server files
    gateway_host: Optional[str] = None                       # default: settings (0.0.0.0)
    gateway_port: Optional[int] = None                       # default: settings (9000 / 9200 per mode)
    seed: Optional[bytes] = None                             # tests only; default: the existing seed
    autostart_gateway: bool = True
    allowed_origins: tuple = DEFAULT_ORIGINS
    device_options: dict = field(default_factory=dict)       # scanner / mac_reader / gateway_ip (tests)


def options_from_env() -> AppOptions:
    """VPN_DASHBOARD_DATA_DIR (see paths.data_dir) and VPN_GATEWAY_AUTOSTART=0 (start without the gateway)."""
    import os
    return AppOptions(autostart_gateway=os.environ.get("VPN_GATEWAY_AUTOSTART", "1") != "0")


class AppState:
    def __init__(self, options: Optional[AppOptions] = None):
        o = self.options = options or options_from_env()
        dd = self.data_dir = Path(o.data_dir or data_dir())
        dd.mkdir(parents=True, exist_ok=True)
        dd.chmod(0o700)
        self.registry = default_registry()
        self.db = Database(dd / "dashboard.db")
        self.bus = EventBus(first_id=self.db.max_event_id() + 1)
        self.recorder = EventRecorder(self.bus, self.db)
        self.audit = AuditLog(self.bus, db=self.db)
        self._import_legacy_audit(dd / "audit.jsonl")
        self.auth = Auth(self.db)
        self.config = ConfigStore(self.registry, dd / "config.json")
        self.secrets = SecretStore(dd / "secrets.json")
        self.blocklist = BlockList(self.db)
        self.jobs = JobManager(self.bus)
        self.allowlist_paths = {k: Path(p) for k, p in (o.allowlist_paths or {
            k: d / ALLOWLIST_NAME for k, d in ORIGINAL_GATEWAY_DIRS.items()}).items()}
        files = {k: AllowlistFile(p, k, backup_dir=dd / "backups" / "allowlists" / k)
                 for k, p in self.allowlist_paths.items()}
        self.provisioner = Provisioner(self.registry, self.audit, files)
        self.devices = DeviceManager(self.bus, registry=self.registry, secret_store=self.secrets, audit=self.audit,
                                     boards=BoardRegistry(dd / "boards.json"), provisioner=self.provisioner,
                                     gateway_ports=self.config.get().gateway.ports,
                                     board_ping_interval=self.config.get().gateway.board_ping_interval,
                                     flasher=Flasher(dd / "backups" / "firmware"), **o.device_options)
        self.gateway = GatewayController(self.bus, self.registry, self.config, self.blocklist.is_blocked,
                                         self.allowlist_paths, o.gateway_host, o.gateway_port, o.seed)

    def _import_legacy_audit(self, path: Path) -> None:
        """Step-4 entries were written to audit.jsonl before the database existed: import them once."""
        if not path.exists():
            return
        for line in path.read_text().splitlines():
            if line.strip():
                e = json.loads(line)
                self.db.execute("INSERT INTO audit (ts, actor, action, device, ok, message, details) VALUES "
                                "(?,?,?,?,?,?,?)", (e["ts"], e["actor"], e["action"], e.get("device"),
                                                    int(e.get("ok", True)), e["message"],
                                                    json.dumps(e.get("details", {}), sort_keys=True)))
        path.rename(path.with_name("audit.jsonl.imported"))

    def startup(self) -> None:
        self.bus.emit(Phase.GATEWAY, "Dashboard backend started", status=Status.INFO)
        if self.options.autostart_gateway:
            try:
                self.gateway.start()
            except GatewayError as e:
                self.bus.emit(Phase.GATEWAY, f"The VPN gateway did not start: {e}", level=Level.ERROR,
                              status=Status.FAIL)

    def shutdown(self) -> None:
        try:
            self.gateway.stop()
        finally:
            self.devices.hub.stop_all()
            self.recorder.close()
            self.db.close()
