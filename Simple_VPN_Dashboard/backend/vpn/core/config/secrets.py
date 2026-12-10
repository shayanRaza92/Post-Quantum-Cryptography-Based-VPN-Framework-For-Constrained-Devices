"""
Local secrets entered on the Settings page: the Wi-Fi network the boards join.

Stored in DATA_DIR/secrets.json (git-ignored, mode 0600). Once saved, the values are never sent
back to the dashboard in full: only masked() is meant for the API. get_wifi() is for the
firmware build step, which writes them into the temporary copy of config.h.
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .paths import data_dir
from .store import ConfigError, write_private_json


class WifiCredentials(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    ssid: str = Field(min_length=1)
    password: str = Field(min_length=8, max_length=63)     # WPA2-PSK passphrase

    @field_validator("ssid")
    @classmethod
    def _ssid(cls, v: str) -> str:
        if len(v.encode("utf-8")) > 32:
            raise ValueError("the Wi-Fi name can be at most 32 bytes")
        return v

    @field_validator("ssid", "password")
    @classmethod
    def _c_string_safe(cls, v: str) -> str:
        # Written into a C string literal in config.h: refuse anything that could break out of it
        if any(c in v for c in '"\\\n\r\0'):
            raise ValueError('must not contain ", \\, line breaks or NUL')
        return v

    def __repr__(self) -> str:
        return f"WifiCredentials(ssid={mask_ssid(self.ssid)!r}, password='********')"

    __str__ = __repr__


def mask_ssid(ssid: str) -> str:
    """First two characters only: enough to recognise the network, never the whole name."""
    return ssid[:2] + "•" * 6 if len(ssid) > 2 else "•" * 6


class SecretStore:
    def __init__(self, path: Optional[Path] = None):
        self._path = path or data_dir() / "secrets.json"
        self._lock = threading.Lock()

    def _read(self) -> dict:
        if not self._path.exists():
            return {}
        try:
            return json.loads(self._path.read_text())
        except (OSError, ValueError) as e:
            raise ConfigError(f"{self._path} is unreadable: {e}") from None

    def set_wifi(self, ssid: str, password: str) -> None:
        try:
            creds = WifiCredentials(ssid=ssid, password=password)
        except ValidationError as e:
            raise ConfigError("; ".join(f"{err['loc'][0]}: {err['msg']}" for err in e.errors())) from None
        with self._lock:
            data = self._read()
            data["wifi"] = creds.model_dump()
            write_private_json(self._path, data)

    def get_wifi(self) -> Optional[WifiCredentials]:
        """Full credentials. Only for the firmware build: never return these through the API."""
        with self._lock:
            wifi = self._read().get("wifi")
        return WifiCredentials.model_validate(wifi) if wifi else None

    def clear_wifi(self) -> None:
        with self._lock:
            data = self._read()
            if data.pop("wifi", None) is not None:
                write_private_json(self._path, data)

    def masked(self) -> dict:
        """What the dashboard may show."""
        wifi = self.get_wifi()
        if wifi is None:
            return {"wifi_configured": False, "wifi_ssid": None, "wifi_password": None}
        return {"wifi_configured": True, "wifi_ssid": mask_ssid(wifi.ssid), "wifi_password": "********"}

    def __repr__(self) -> str:
        return f"<SecretStore {self._path.name}>"
