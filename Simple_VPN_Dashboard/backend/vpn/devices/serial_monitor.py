"""
Reads each board's serial output (115200 baud) and shows it on the Board Output page.

The firmware prints key material (K_session, K_c2s, K_s2c in full, 8-byte key prefixes, previews of
nonces and ciphertexts) and the Wi-Fi name. Every line is masked BEFORE it is stored or published:
  * any run of 12+ hex characters becomes  <N B SHA256:xxxx:xxxx>  (a fingerprint, never the value),
  * the Wi-Fi name and password are replaced by their masked form.
Facts the dashboard needs are read from the raw line first and kept in memory only:
device ID, suite, public key (public, used for provisioning), the board's IP, tunnel state.
"""
from __future__ import annotations

import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, Iterable, List, Optional

import serial

from vpn.core.config.secrets import mask_ssid
from vpn.core.events import EventBus, Level, Phase, Status
from vpn.core.fingerprint import fingerprint

BAUD = 115200
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{12,}")
_PUBLIC_KEY = re.compile(r"Public Key\s*:\s*([0-9A-Fa-f]{64,})\s*$")
_DEVICE_ID = re.compile(r"Device ID\s*:\s*([a-zA-Z0-9_-]{1,16})\s*$")
_ACK_FOR = re.compile(r"SERVER_ACK_FOR_([a-zA-Z0-9_-]{1,16}):")      # the gateway's reply names the board
_IP = re.compile(r"ESP32 IP\s*:\s*(\d{1,3}(?:\.\d{1,3}){3})")
_KEY_SIZES = {32: "ed25519"}     # both modes: the same Ed25519 key, same NVS slot


def mask_hex(text: str) -> str:
    def repl(m):
        run = m.group()
        if run.isdigit() and len(run) < 16:              # a plain number (e.g. a counter), not hex data
            return run
        if len(run) % 2 == 0:
            return f"<{len(run) // 2} B {fingerprint(bytes.fromhex(run), 8)}>"
        return f"<{len(run)} hex chars hidden>"
    return _HEX_RUN.sub(repl, text)


def make_masker(secrets: Iterable[str] = ()) -> Callable[[str], str]:
    """Masks hex and the given strings (Wi-Fi name / password). The Wi-Fi name is shown masked."""
    replacements = sorted(((s, mask_ssid(s)) for s in secrets if s), key=lambda x: -len(x[0]))

    def mask(line: str) -> str:
        for secret, shown in replacements:
            line = line.replace(secret, shown)
        return mask_hex(line)
    return mask


@dataclass
class BoardObservation:
    """What the serial output has told us about the board on one port (no secrets)."""
    port: str
    firmware: Optional[str] = None        # "classical" / "mlkem512" from the boot banner
    device_id: Optional[str] = None
    public_key: Optional[bytes] = field(default=None, repr=False)
    key_suite: Optional[str] = None       # signature algorithm of the printed public key ("ed25519")
    ip: Optional[str] = None
    wifi_connected: bool = False
    tunnel: Optional[str] = None          # "up" / "down"
    last_line_at: Optional[float] = None
    key_seen_at: Optional[float] = None

    def to_dict(self) -> dict:
        return {"port": self.port, "firmware": self.firmware, "device_id": self.device_id,
                "public_key_fingerprint": fingerprint(self.public_key) if self.public_key else None,
                "key_suite": self.key_suite, "ip": self.ip, "wifi_connected": self.wifi_connected,
                "tunnel": self.tunnel, "last_line_at": self.last_line_at}


def observe(obs: BoardObservation, raw: str) -> None:
    """Updates the observation from one RAW line (before masking)."""
    line = raw.strip()
    if "Key Agreement VPN (Ed25519 + ML-KEM-512" in line:
        obs.firmware, obs.tunnel, obs.wifi_connected = "mlkem512", None, False
    elif line == "Classical VPN":
        obs.firmware, obs.tunnel, obs.wifi_connected = "classical", None, False
    if m := _DEVICE_ID.search(line):
        obs.device_id = m.group(1)
    elif obs.device_id is None and (m := _ACK_FOR.search(line)):
        obs.device_id = m.group(1)                # terminal opened after the board printed its ID
    if m := _PUBLIC_KEY.search(line):
        hex_key = m.group(1)
        if len(hex_key) % 2 == 0 and len(hex_key) // 2 in _KEY_SIZES:
            obs.public_key = bytes.fromhex(hex_key)
            obs.key_suite = _KEY_SIZES[len(obs.public_key)]
            obs.key_seen_at = time.time()
    if m := _IP.search(line):
        obs.ip = m.group(1)                       # station IP, or 192.168.4.1 in the old access-point mode
    if line.startswith("[WIFI] Connected"):
        obs.wifi_connected = True
    if line.startswith("[TUNNEL ACTIVE]"):
        obs.tunnel = "up"
    elif line.startswith("[TUNNEL] Connection to gateway lost") or "Closing connection" in line \
            or line.startswith("[AUTH] Handshake failed"):
        obs.tunnel = "down"


class PortMonitor:
    def __init__(self, port: str, bus: EventBus, masker: Callable[[str], str], history: int = 2000,
                 device_id: Optional[str] = None):
        self.port = port
        self.bus = bus
        self.masker = masker
        self.device_id = device_id               # the board's fixed ID (from the board registry), if known
        self.lines: Deque[dict] = deque(maxlen=history)
        self.observation = BoardObservation(port)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._serial: Optional[serial.Serial] = None
        self.error: Optional[str] = None
        self._seq = 0

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name=f"serial-{self.port}")
        self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)
        self._thread = None

    def _open(self) -> serial.Serial:
        s = serial.Serial()
        s.port, s.baudrate, s.timeout = self.port, BAUD, 0.5
        s.dtr = False                            # do not reset the board when the port opens
        s.rts = False
        s.open()
        return s

    def _run(self) -> None:
        try:
            self._serial = self._open()
            self.error = None
        except (serial.SerialException, OSError) as e:
            self.error = str(e)
            self.bus.emit(Phase.BOARD, f"Cannot open {self.port}: {e}", level=Level.ERROR, status=Status.FAIL,
                          details={"port": self.port})
            return
        pending = b""
        try:
            while not self._stop.is_set():
                try:
                    chunk = self._serial.read(4096)
                except (serial.SerialException, OSError) as e:
                    self.error = str(e)
                    self.bus.emit(Phase.BOARD, f"Serial port {self.port} lost: {e}", level=Level.WARNING,
                                  status=Status.FAIL, details={"port": self.port})
                    return
                if not chunk:
                    continue
                pending += chunk
                *complete, pending = pending.split(b"\n")
                for raw in complete:
                    self.feed_line(raw.decode("utf-8", errors="replace").rstrip("\r"))
                if len(pending) > 16384:                 # no newline for a long time: flush it
                    self.feed_line(pending.decode("utf-8", errors="replace"))
                    pending = b""
        finally:
            try:
                self._serial.close()
            except Exception:
                pass

    def write_line(self, text: str) -> None:
        """Types one line into the board's serial input (the firmware sends it through the tunnel).
        The line is also shown in the output, marked as typed, like a terminal's local echo."""
        ser = self._serial
        if not self.running or ser is None or not ser.is_open:
            raise serial.SerialException(f"the terminal of {self.port} is not open: open it first")
        ser.write(text.encode("utf-8") + b"\n")
        ser.flush()
        self._seq += 1
        self.lines.append({"seq": self._seq, "ts": time.time(), "port": self.port, "text": f"> {self.masker(text)}",
                           "typed": True})

    def feed_line(self, raw: str) -> Optional[dict]:
        """Processes one raw line (also used by tests). Returns the stored, masked entry."""
        observe(self.observation, raw)
        self.observation.last_line_at = time.time()
        text = self.masker(raw)
        if not text.strip():
            return None
        self._seq += 1
        entry = {"seq": self._seq, "ts": time.time(), "port": self.port, "text": text}
        self.lines.append(entry)
        device = self.device_id or self.observation.device_id
        level = Level.WARNING if any(k in text for k in ("[ERROR]", "failed", "FAILED", "lost")) else Level.DEBUG
        self.bus.emit(Phase.BOARD, text[:500], level=level, device=device,
                      algorithm=self.observation.firmware, details={"port": self.port, "line": self._seq},
                      raw=text if len(text) > 500 else None)
        return entry


class SerialHub:
    """One PortMonitor per board. pause(port) releases a port for flashing / esptool."""

    def __init__(self, bus: EventBus, masker_factory: Callable[[], Callable[[str], str]]):
        self.bus = bus
        self._masker_factory = masker_factory
        self._monitors: Dict[str, PortMonitor] = {}
        self._lock = threading.Lock()

    def monitor(self, port: str) -> PortMonitor:
        with self._lock:
            if port not in self._monitors:
                self._monitors[port] = PortMonitor(port, self.bus, self._masker_factory())
            return self._monitors[port]

    def start(self, port: str, device_id: Optional[str] = None) -> PortMonitor:
        m = self.monitor(port)
        if device_id:
            m.device_id = device_id
        m.masker = self._masker_factory()        # picks up a changed Wi-Fi setting
        m.start()
        return m

    def stop(self, port: str) -> None:
        with self._lock:
            m = self._monitors.get(port)
        if m:
            m.stop()

    def stop_all(self) -> None:
        for port in list(self._monitors):
            self.stop(port)

    def pause(self, port: str):
        hub = self

        class _Paused:
            def __enter__(self):
                self.was_running = hub.monitor(port).running
                hub.stop(port)
                time.sleep(0.2)
                return self

            def __exit__(self, *exc):
                if self.was_running:
                    hub.start(port)
                return False
        return _Paused()

    def lines(self, port: str, after: int = 0, limit: int = 500) -> List[dict]:
        m = self._monitors.get(port)
        if not m:
            return []
        return [l for l in list(m.lines) if l["seq"] > after][-limit:]

    def observation(self, port: str) -> Optional[BoardObservation]:
        m = self._monitors.get(port)
        return m.observation if m else None

    def wait_for_key(self, port: str, suite_key: str, since: float, timeout: float) -> Optional[BoardObservation]:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            obs = self.observation(port)
            if obs and obs.public_key and obs.key_suite is not None and (obs.key_seen_at or 0) >= since:
                return obs
            time.sleep(0.2)
        return None
