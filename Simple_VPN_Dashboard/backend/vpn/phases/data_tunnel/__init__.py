"""
Phase 3: AES-256-GCM data tunnel (refactored from SecureTunnel in laptop_server/secure_tunnel.py and
VpnSession._handle_data in laptop_server/tunnel_session.py).

  frame     = [2B LEN][8B SEQ][ciphertext][16B tag],   LEN = 8 + N + 16
  nonce     = direction (C2S = 1, S2C = 2, 4 B) || SEQ (8 B)
  AAD       = SPI || epoch || LEN || SEQ
  plaintext = [1B TYPE: DATA / REKEY_REQ / REKEY_RESP][payload]
SEQ starts at 0 and must go up by exactly 1 in each direction (replay / reorder protection).
The gateway answers every DATA frame with "SERVER_ACK_FOR_<device>: <text>", then sends any message
typed on the dashboard for that device.
Decrypted contents are not put in events unless show_payloads is switched on. TrafficLog keeps the last
messages in memory, readable and encrypted side by side, for the dashboard's "with / without VPN" view.
"""
from .tunnel import (DIR_C2S, DIR_S2C, MAX_PAYLOAD, MSG_NAMES, Frame, SecureTunnel, TunnelError)
from .data import MAX_DASHBOARD_MESSAGE, DataHandler, TrafficLog, ack_payload, is_heartbeat, payload_preview, wire_hex

__all__ = ["DIR_C2S", "DIR_S2C", "MAX_PAYLOAD", "MSG_NAMES", "Frame", "SecureTunnel", "TunnelError",
           "MAX_DASHBOARD_MESSAGE", "DataHandler", "TrafficLog", "ack_payload", "is_heartbeat", "payload_preview",
           "wire_hex"]
