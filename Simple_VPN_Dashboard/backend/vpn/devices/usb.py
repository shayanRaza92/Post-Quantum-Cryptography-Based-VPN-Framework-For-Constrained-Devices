"""USB serial ports that may be ESP32 boards (USB-UART bridges and the ESP32 native USB)."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import List, Optional

from serial.tools import list_ports

KNOWN_BRIDGES = {
    (0x10C4, 0xEA60): "Silicon Labs CP210x",
    (0x1A86, 0x7523): "WCH CH340",
    (0x1A86, 0x55D4): "WCH CH9102",
    (0x1A86, 0x55D3): "WCH CH343",
    (0x0403, 0x6001): "FTDI FT232R",
    (0x0403, 0x6010): "FTDI FT2232",
    (0x0403, 0x6015): "FTDI FT231X",
}
ESPRESSIF_VID = 0x303A


@dataclass(frozen=True)
class UsbPort:
    port: str                      # e.g. /dev/cu.usbserial-110
    vid: int
    pid: int
    bridge: str                    # USB-UART chip
    serial_number: Optional[str]   # many CH340s have none
    location: Optional[str]        # USB topology, e.g. "1-1"
    description: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["vid"], d["pid"] = f"{self.vid:04X}", f"{self.pid:04X}"
        return d


def _bridge(vid: int, pid: int) -> Optional[str]:
    if (vid, pid) in KNOWN_BRIDGES:
        return KNOWN_BRIDGES[(vid, pid)]
    if vid == ESPRESSIF_VID:
        return "Espressif native USB"
    return None


def scan(ports=None) -> List[UsbPort]:
    """Every connected port with a known ESP32 USB bridge. On macOS only the /dev/cu.* device is used."""
    found = []
    for p in (ports if ports is not None else list_ports.comports()):
        if p.vid is None or p.pid is None:
            continue
        bridge = _bridge(p.vid, p.pid)
        if bridge is None or p.device.startswith("/dev/tty."):
            continue
        found.append(UsbPort(p.device, p.vid, p.pid, bridge, p.serial_number or None, p.location or None,
                             p.description or ""))
    return sorted(found, key=lambda u: u.port)
