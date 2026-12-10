"""
Registers a board's public key in a gateway's allowlist after the admin confirms it.

Both firmwares (classical and ML-KEM-512) keep the SAME Ed25519 identity in the same NVS namespace
("vpn_identity"), so a board has one public key. The Settings page registers it in BOTH allowlists at
once, so the board connects in either mode; status() shows where each board is registered.

Checks before anything is written:
  * the key has the right size and is a valid key for the suite's signature algorithm,
  * no OTHER device in that allowlist has the same key (duplicates are refused),
  * replacing an existing, different key needs explicit confirmation (replace=True).
Both allowlist files are backed up before a change; every change goes to the audit log
(who, when, which board, which fingerprint).
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from vpn.core.audit import AuditLog
from vpn.core.config import ORIGINAL_GATEWAY_DIRS
from vpn.core.fingerprint import fingerprint
from vpn.core.registry import AlgorithmRegistry

from .allowlist_files import AllowlistFile, AllowlistFileError

ALLOWLIST_NAME = "authorized_devices.json"


class ProvisioningError(RuntimeError):
    pass


@dataclass(frozen=True)
class ProvisioningPlan:
    """What will happen, shown to the admin before they confirm."""
    suite: str
    device_id: str
    fingerprint: str
    action: str                       # "add", "replace" or "unchanged"
    previous_fingerprint: Optional[str]
    duplicate_of: List[str]           # other devices with the same key (provisioning refused)

    @property
    def allowed(self) -> bool:
        return not self.duplicate_of

    def to_dict(self) -> dict:
        return {"suite": self.suite, "device_id": self.device_id, "fingerprint": self.fingerprint,
                "action": self.action, "previous_fingerprint": self.previous_fingerprint,
                "duplicate_of": self.duplicate_of, "allowed": self.allowed}


def _key_or_none(value) -> Optional[bytes]:
    try:
        return bytes.fromhex(str(value).strip())
    except ValueError:
        return None


class Provisioner:
    def __init__(self, registry: AlgorithmRegistry, audit: AuditLog,
                 files: Optional[Dict[str, AllowlistFile]] = None):
        self.registry = registry
        self.audit = audit
        self.files = files or {k: AllowlistFile(d / ALLOWLIST_NAME, k) for k, d in ORIGINAL_GATEWAY_DIRS.items()}

    def _algorithm(self, suite_key: str):
        return self.registry.authentication(self.registry.suite(suite_key).authentication)

    def plan(self, suite_key: str, device_id: str, public_key: bytes) -> ProvisioningPlan:
        alg = self._algorithm(suite_key)
        if not alg.is_valid_public_key(public_key):
            raise ProvisioningError(f"not a {alg.info.name} public key ({len(public_key)} B)")
        entries = self.files[suite_key].read()
        duplicates = sorted(d for d, v in entries.items()
                            if not d.startswith("_") and d != device_id and _key_or_none(v) == public_key)
        previous = _key_or_none(entries[device_id]) if device_id in entries else None
        if previous is None and device_id in entries:
            previous = b""
        action = "add" if device_id not in entries else ("unchanged" if previous == public_key else "replace")
        return ProvisioningPlan(suite_key, device_id, fingerprint(public_key), action,
                                fingerprint(previous) if previous else None, duplicates)

    def register(self, suite_key: str, device_id: str, public_key: bytes, *, actor: str,
                 replace: bool = False, board_mac: Optional[str] = None) -> ProvisioningPlan:
        plan = self.plan(suite_key, device_id, public_key)
        details = dict(plan.to_dict(), board_mac=board_mac, allowlist=str(self.files[suite_key].path))
        if not plan.allowed:
            self.audit.record(actor, "provision", f"Refused: {device_id}'s {suite_key} key is already registered "
                              f"for {', '.join(plan.duplicate_of)}", device=device_id, details=details, ok=False)
            raise ProvisioningError(f"the same public key is already registered for {', '.join(plan.duplicate_of)}")
        if plan.action == "unchanged":
            return plan
        if plan.action == "replace" and not replace:
            raise ProvisioningError(f"{device_id} is already registered with another key "
                                    f"({plan.previous_fingerprint}); confirm replacing it")
        backups = self._backup_all()               # as agreed: back up BOTH allowlists before a change
        self.files[suite_key].set_key(device_id, public_key, backup=False)
        details["backups"] = backups
        self.audit.record(actor, "provision", f"{'Added' if plan.action == 'add' else 'Replaced'} {device_id} in the "
                          f"{suite_key} allowlist ({plan.fingerprint})", device=device_id, details=details)
        return plan

    def unregister(self, suite_key: str, device_id: str, *, actor: str) -> None:
        entries = self.files[suite_key].read()
        if device_id not in entries:
            raise ProvisioningError(f"{device_id} is not in the {suite_key} allowlist")
        key = _key_or_none(entries[device_id])
        backups = self._backup_all()
        self.files[suite_key].remove(device_id, backup=False)
        self.audit.record(actor, "unprovision", f"Removed {device_id} from the {suite_key} allowlist",
                          device=device_id, details={"suite": suite_key, "fingerprint": fingerprint(key) if key else None,
                                                     "backups": backups})

    def _backup_all(self) -> Dict[str, Optional[str]]:
        out = {}
        for suite_key, f in self.files.items():
            path = f.backup()
            out[suite_key] = path.name if path else None
        return out

    def restore(self, suite_key: str, backup_name: str, *, actor: str) -> None:
        try:
            result = self.files[suite_key].restore(backup_name)
        except AllowlistFileError as e:
            raise ProvisioningError(str(e)) from None
        self.audit.record(actor, "restore_allowlist", f"Restored the {suite_key} allowlist from {backup_name}",
                          details={"suite": suite_key, "restored": backup_name,
                                   "backup_of_current": Path(result["backup"]).name if result["backup"] else None})

    def status(self) -> Dict[str, dict]:
        """For every device ID in either allowlist: its key fingerprint per suite, and duplicates."""
        out: Dict[str, dict] = {}
        for suite_key, f in self.files.items():
            entries = {d: _key_or_none(v) for d, v in f.read().items() if not d.startswith("_")}
            by_key: Dict[bytes, List[str]] = {}
            for d, k in entries.items():
                if k:
                    by_key.setdefault(k, []).append(d)
            for d, k in entries.items():
                row = out.setdefault(d, {})
                row[suite_key] = {"fingerprint": fingerprint(k) if k else None,
                                  "shares_key_with": sorted(x for x in by_key.get(k, []) if x != d) if k else []}
        return out
