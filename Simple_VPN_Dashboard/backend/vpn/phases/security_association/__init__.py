"""
Phase 2: security association bound to the handshake (refactored from laptop_server/secure_tunnel.py).

  TH    = SHA-256("VPN-v1|SA-BIND|" || MSG1 || MSG2 || MSG3 || MSG4 || PK_client || PK_gateway)
  PRK   = HMAC-SHA256(key = TH, K_session)
  SPI   = first 4 B of HMAC-SHA256(PRK, "VPN-v1|SA|SPI" || epoch (4B BE) || 0x01)
  K_c2s = HMAC-SHA256(PRK, "VPN-v1|SA|C2S" || epoch || 0x01)     ESP32 -> gateway
  K_s2c = HMAC-SHA256(PRK, "VPN-v1|SA|S2C" || epoch || 0x01)     gateway -> ESP32
After a rekey the next K_session is HMAC(HMAC(K_session_old, SS_new), "VPN-v1|REKEY" || epoch || 0x01)
and a new SA is derived from it, still bound to TH.
"""
from .sa import (SecurityAssociation, derive_rekeyed_session_key, derive_security_association,
                 handshake_hash, report_installed)

__all__ = ["SecurityAssociation", "derive_rekeyed_session_key", "derive_security_association",
           "handshake_hash", "report_installed"]
