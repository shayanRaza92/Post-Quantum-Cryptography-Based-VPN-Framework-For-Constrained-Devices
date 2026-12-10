"""
Phase 1, authentication (sequence diagram: registered-key lookup, gateway signature over H_srv,
device signature over H_cli).

Refactored from DeviceAllowlist and GatewayCrypto.sign_server_transcript / verify_client_transcript
in laptop_server/crypto_engine.py. The signature algorithm comes from the registry, so the same
code serves Ed25519 in both modes.
"""
from .allowlist import DeviceAllowlist
from .authenticator import Authenticator

__all__ = ["DeviceAllowlist", "Authenticator"]
