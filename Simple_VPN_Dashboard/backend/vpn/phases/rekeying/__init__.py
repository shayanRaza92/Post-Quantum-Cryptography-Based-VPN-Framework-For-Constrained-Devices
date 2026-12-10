"""
Phase 4: in-tunnel rekeying started by the ESP32 (refactored from VpnSession._check_rekey_request,
_finish_rekey, _handle_rekey and _enforce_rekey_policy in laptop_server/tunnel_session.py).

  REKEY_REQ  (ESP32 -> gateway)  [4B epoch][client key share]   epoch must be current + 1
  REKEY_RESP (gateway -> ESP32)  [4B epoch][server key share]   sealed with the OLD keys
  then both sides install the SA of the new epoch (security_association).
Policy: a rekey sooner than rekey_min_interval is refused; DATA after rekey_max_messages frames
or rekey_max_seconds with one key is refused (the session is closed).
"""
from .rekey import RekeyOutcome, RekeyPolicy, Rekeyer

__all__ = ["RekeyOutcome", "RekeyPolicy", "Rekeyer"]
