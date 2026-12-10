"""
Everything that can be changed on the Settings page, with the defaults of the original gateways
(Non_PQC_VPN and MLKEM512_VPN laptop_server/config.py). Values are validated, including against what
the unchanged ESP32 firmware does, so a setting can never silently disconnect the boards.
"""
from typing import Dict, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import protocol as P


class GatewaySettings(BaseModel):
    """Gateway parameters from laptop_server/config.py (identical in both VPNs except port and timeout)."""
    model_config = ConfigDict(extra="forbid")

    host: str = Field("0.0.0.0", description="Listen address (0.0.0.0 = every network adapter)")
    ports: Dict[str, int] = Field(
        default_factory=lambda: {"classical": 9000, "mlkem512": 9200},
        description="TCP port the ESP32s connect to, per mode (the same as each firmware's config.h)")
    handshake_timeout: Dict[str, float] = Field(
        default_factory=lambda: {"classical": 10.0, "mlkem512": 15.0},
        description="Seconds a board has to finish MSG 1-4, per mode")
    tunnel_idle_timeout: float = Field(30.0, ge=5.0, le=3600.0,
                                       description="Close a tunnel after this many seconds without a frame "
                                                   "(while the boards' automatic pings are off, see idle_timeout())")
    board_ping_interval: float = Field(0.0, ge=0.0, le=600.0,
                                       description="Seconds between the boards' automatic STATUS_PING; 0 = off, "
                                                   "boards send only typed messages. Applied when boards are flashed")
    max_concurrent_handshakes: int = Field(8, ge=1, le=256, description="Handshakes in progress at once (all IPs)")
    rate_limit_window_sec: float = Field(10.0, gt=0, le=3600.0, description="Sliding window for the per-IP rate limit")
    rate_limit_max_per_ip: int = Field(5, ge=1, le=1000, description="New connections per IP within the window")
    max_handshakes_per_ip: int = Field(2, ge=1, le=256, description="Handshakes in progress at once from one IP")
    allowlist_recheck_interval: float = Field(5.0, ge=0.5, le=600.0,
                                              description="Seconds between checks that a live tunnel's key is still registered")
    tunnel_poll_interval: float = Field(1.0, ge=0.05, le=10.0, description="Socket read timeout inside the tunnel loop")
    rekey_max_messages: int = Field(2000, le=1_000_000, description="Frames a board may send with one key")
    rekey_max_seconds: float = Field(600.0, le=86_400.0, description="Maximum age of one key")
    rekey_min_interval: float = Field(5.0, ge=0.0, description="Rekeys closer together than this are refused")

    @field_validator("ports")
    @classmethod
    def _ports(cls, v: Dict[str, int]) -> Dict[str, int]:
        for suite, port in v.items():
            if not 1024 <= port <= 65535:
                raise ValueError(f"port for {suite} must be 1024-65535")
        return v

    @field_validator("handshake_timeout")
    @classmethod
    def _timeouts(cls, v: Dict[str, float]) -> Dict[str, float]:
        for suite, seconds in v.items():
            if not 1.0 <= seconds <= 120.0:
                raise ValueError(f"handshake timeout for {suite} must be 1-120 s")
        return v

    @model_validator(mode="after")
    def _compatible_with_firmware(self):
        if self.max_handshakes_per_ip > self.max_concurrent_handshakes:
            raise ValueError("max_handshakes_per_ip cannot exceed max_concurrent_handshakes")
        # The boards rekey after 1,000 messages or 300 s, never sooner than 6 s after the last key.
        if self.rekey_max_messages <= P.FIRMWARE_REKEY_AFTER_MESSAGES:
            raise ValueError(f"rekey_max_messages must be above {P.FIRMWARE_REKEY_AFTER_MESSAGES} "
                             "(the boards rekey after that many messages)")
        if self.rekey_max_seconds <= P.FIRMWARE_REKEY_AFTER_S:
            raise ValueError(f"rekey_max_seconds must be above {P.FIRMWARE_REKEY_AFTER_S:.0f} "
                             "(the boards rekey after that many seconds)")
        if self.rekey_min_interval >= P.FIRMWARE_REKEY_MIN_AGE_S:
            raise ValueError(f"rekey_min_interval must be below {P.FIRMWARE_REKEY_MIN_AGE_S:.0f} s "
                             "(the boards wait that long between rekeys)")
        if 0 < self.board_ping_interval < 1.0:
            raise ValueError("board_ping_interval must be 0 (off) or at least 1 s")
        ping = self.board_ping_interval or P.FIRMWARE_PING_INTERVAL_S
        if self.tunnel_idle_timeout <= 2 * ping:
            raise ValueError(f"tunnel_idle_timeout is too short for the boards' {ping:g} s ping interval")
        return self

    def idle_timeout(self) -> float:
        """Silence after which a tunnel is closed. Boards without automatic pings may send nothing until
        their next time-based rekey (every 300 s), so then the gateway waits for that instead."""
        if self.board_ping_interval == 0:
            return max(self.tunnel_idle_timeout, P.FIRMWARE_REKEY_AFTER_S + 60.0)
        return self.tunnel_idle_timeout

    def handshake_timeout_for(self, suite_key: str) -> float:
        return self.handshake_timeout.get(suite_key, 15.0)

    def port_for(self, suite_key: str) -> int:
        return self.ports.get(suite_key, 9000)



class DashboardConfig(BaseModel):
    """The whole persisted configuration. pending_suite is set while a mode switch is being applied."""
    model_config = ConfigDict(extra="forbid")

    active_suite: str = "classical"
    pending_suite: Optional[str] = None
    gateway: GatewaySettings = Field(default_factory=GatewaySettings)
