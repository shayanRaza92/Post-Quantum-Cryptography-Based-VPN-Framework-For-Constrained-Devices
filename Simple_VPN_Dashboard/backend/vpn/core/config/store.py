"""
Persistent dashboard configuration (DATA_DIR/config.json) with ACTIVE and PENDING suites.

Choosing a mode on the Settings page sets `pending_suite`. Nothing changes on the gateway or the
boards until the switch is confirmed; apply_pending() is called once the boards have been flashed and
the gateway restarted with the new mode.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Optional, Tuple

from pydantic import ValidationError

from .paths import data_dir
from .settings import DashboardConfig, GatewaySettings

if TYPE_CHECKING:
    from ..registry import AlgorithmRegistry


class ConfigError(ValueError):
    pass


def write_private_json(path: Path, data: dict) -> None:
    """Atomic write (temp file + rename), readable by this user only (0600)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        if hasattr(os, "fchmod"):              # not on Windows before Python 3.13
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class ConfigStore:
    def __init__(self, registry: "AlgorithmRegistry", path: Optional[Path] = None):
        self._registry = registry
        self._path = path or data_dir() / "config.json"
        self._lock = threading.Lock()
        self._config = self._load()

    @property
    def path(self) -> Path:
        return self._path

    # ------------------------------------------------------------------ load / save
    def _load(self) -> DashboardConfig:
        if not self._path.exists():
            config = DashboardConfig()
        else:
            try:
                config = DashboardConfig.model_validate(json.loads(self._path.read_text()))
            except (OSError, ValueError, ValidationError) as e:
                raise ConfigError(f"{self._path} is not a valid dashboard configuration: {e}") from None
        self._check_suite(config.active_suite)
        if config.pending_suite is not None:
            self._check_suite(config.pending_suite)
        return config

    def _save(self, config: DashboardConfig) -> None:
        write_private_json(self._path, config.model_dump(mode="json"))
        self._config = config

    def _check_suite(self, key: str) -> None:
        from ..registry import RegistryError
        try:
            self._registry.suite(key)
        except RegistryError as e:
            raise ConfigError(str(e)) from None

    # ------------------------------------------------------------------ reading
    def get(self) -> DashboardConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    # ------------------------------------------------------------------ settings
    def update_gateway(self, **changes) -> GatewaySettings:
        """Validates the merged settings as a whole; nothing is saved if any value is invalid."""
        with self._lock:
            merged = {**self._config.gateway.model_dump(), **changes}
            try:
                gateway = GatewaySettings.model_validate(merged)
            except ValidationError as e:
                raise ConfigError(_errors(e)) from None
            self._save(self._config.model_copy(update={"gateway": gateway}))
            return gateway.model_copy(deep=True)

    # ------------------------------------------------------------------ suites (active / pending)
    def select_pair(self, authentication_id: str, key_exchange_id: str) -> Optional[str]:
        """Sets the pending suite for an authentication + key exchange pair. Only valid pairs
        (registered suites) are accepted. Selecting the active pair clears the pending change.
        Returns the pending suite key, or None if nothing is pending."""
        suite = self._registry.suite_for(authentication_id, key_exchange_id)
        if suite is None:
            raise ConfigError(f"{authentication_id} + {key_exchange_id} is not a supported pair")
        return self.set_pending_suite(suite.key)

    def set_pending_suite(self, key: str) -> Optional[str]:
        self._check_suite(key)
        ok, reason = self._registry.suite_availability(self._registry.suite(key))
        if not ok:
            raise ConfigError(f"suite {key} is not available: {reason}")
        with self._lock:
            pending = None if key == self._config.active_suite else key
            self._save(self._config.model_copy(update={"pending_suite": pending}))
            return pending

    def clear_pending(self) -> None:
        with self._lock:
            self._save(self._config.model_copy(update={"pending_suite": None}))

    def apply_pending(self) -> Tuple[str, str]:
        """Makes the pending suite active. Returns (previous active, new active)."""
        with self._lock:
            pending = self._config.pending_suite
            if pending is None:
                raise ConfigError("no pending suite change to apply")
            previous = self._config.active_suite
            self._save(self._config.model_copy(update={"active_suite": pending, "pending_suite": None}))
            return previous, pending


def _errors(e: ValidationError) -> str:
    return "; ".join(f"{'.'.join(map(str, err['loc'])) or 'settings'}: {err['msg']}" for err in e.errors())
