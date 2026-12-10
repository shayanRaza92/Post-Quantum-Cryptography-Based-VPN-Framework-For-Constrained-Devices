"""Runs the gateway for the active suite: start, stop, restart, and the pair switch (after the boards
were flashed, the gateway restarts with the new suite)."""
from __future__ import annotations

import threading
from pathlib import Path
from typing import Callable, Dict, Optional

from vpn.core.config.store import ConfigStore
from vpn.core.events import EventBus, Level, Phase, Status
from vpn.core.registry import AlgorithmRegistry

from .server import Gateway, GatewayError


class GatewayController:
    def __init__(self, bus: EventBus, registry: AlgorithmRegistry, config: ConfigStore,
                 is_blocked: Callable[[str], bool], allowlist_paths: Optional[Dict[str, Path]] = None,
                 host: Optional[str] = None, port: Optional[int] = None, seed: Optional[bytes] = None):
        self.bus, self.registry, self.config = bus, registry, config
        self._is_blocked = is_blocked
        self._paths = allowlist_paths or {}
        self._host, self._port, self._seed = host, port, seed
        self._lock = threading.RLock()
        self.gateway: Optional[Gateway] = None
        self.last_error: Optional[str] = None
        self.show_payloads = False

    def start(self, suite_key: Optional[str] = None) -> dict:
        with self._lock:
            if self.gateway and self.gateway.running:
                raise GatewayError("the gateway is already running")
            cfg = self.config.get()
            suite_key = suite_key or cfg.active_suite
            try:
                gw = Gateway(suite_key, self.bus, cfg.gateway, registry=self.registry,
                             allowlist_path=self._paths.get(suite_key), is_blocked=self._is_blocked,
                             seed=self._seed, host=self._host, port=self._port)
                gw.show_payloads = self.show_payloads
                gw.start()
            except (GatewayError, OSError, ValueError) as e:
                self.last_error = str(e)
                raise GatewayError(str(e)) from None
            self.gateway, self.last_error = gw, None
            return self.status()

    def stop(self) -> dict:
        with self._lock:
            if self.gateway:
                self.gateway.stop()
            return self.status()

    def restart(self, suite_key: Optional[str] = None) -> dict:
        with self._lock:
            self.stop()
            return self.start(suite_key)

    def set_show_payloads(self, on: bool) -> None:
        self.show_payloads = bool(on)
        if self.gateway:
            self.gateway.show_payloads = self.show_payloads

    def status(self) -> dict:
        gw = self.gateway
        if gw is None:
            cfg = self.config.get()
            return {"running": False, "suite": self.registry.suite(cfg.active_suite).to_dict(),
                    "error": self.last_error, "show_payloads": self.show_payloads}
        return dict(gw.status(), error=self.last_error)

    def traffic(self, after: int = 0, limit: int = 100, device: Optional[str] = None) -> list:
        """Last tunnel messages, readable and encrypted side by side (empty while stopped)."""
        return self.gateway.traffic.items(after, limit, device) if self.gateway else []

    def traffic_latest_id(self) -> int:
        return self.gateway.traffic.latest_id if self.gateway else 0

    def sessions(self) -> list:
        return self.gateway.session_list() if self.gateway and self.gateway.running else []

    def send_message(self, device_id: str, text: str) -> int:
        """Queues a dashboard message for a connected device (sent through its tunnel after the next ACK).
        Returns how many messages now wait for that device."""
        if not any(s.get("device") == device_id and s.get("state") == "tunnel" for s in self.sessions()):
            raise GatewayError(f"{device_id} is not connected through the VPN right now")
        return self.gateway.data.queue_message(device_id, text)

    def disconnect(self, device_id: str, reason) -> bool:
        return bool(self.gateway and self.gateway.disconnect(device_id, reason))

    def session(self, session_id: str) -> Optional[dict]:
        if not self.gateway:
            return None
        for s in self.gateway.sessions.all():
            if s.ctx.session_id == session_id:
                return s.stats.to_dict()
        return None
