"""
Phase 1, key exchange (sequence diagram: ephemeral X25519 / ML-KEM-512, then HKDF-SHA256).

Refactored from GatewayCrypto.encapsulate / X25519 exchange, derive_session_keys and
compute_confirmation_tag in laptop_server/crypto_engine.py. The algorithm itself comes from the
registry (vpn/algorithms/key_exchange/), so this module works for any registered key exchange.

  salt      = SHA-256(N_cli || N_srv)
  PRK       = HMAC-SHA256(salt, SS)
  K_confirm = HMAC-SHA256(PRK, "VPN-v1|KEY-DERIVATION" || 0x01)
  K_session = HMAC-SHA256(PRK, K_confirm || "VPN-v1|KEY-DERIVATION" || 0x02)
  tag       = HMAC-SHA256(K_confirm, role label || transcript digest)
"""
from .derivation import SessionKeys, confirmation_tag, derive_session_keys, hkdf_salt
from .step import KeyExchangeStep

__all__ = ["SessionKeys", "confirmation_tag", "derive_session_keys", "hkdf_salt", "KeyExchangeStep"]
