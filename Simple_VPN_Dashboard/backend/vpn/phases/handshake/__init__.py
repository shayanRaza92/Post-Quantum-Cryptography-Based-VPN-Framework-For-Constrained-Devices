"""
Phase 1, the 4-message handshake on the wire (refactored from VpnSession._receive_client_hello,
_send_server_proof, _verify_client_proof, _send_auth_verdict and perform_handshake in both
laptop_server/tunnel_session.py copies). Uses the authentication and key_exchange modules.

  MSG 1  ESP32 -> GW  [Ver 1][Alg 1][DeviceID 16, zero-padded][N_cli 32][client key share]
  MSG 2  GW -> ESP32  [N_srv 32][server key share][Sig_GW(H_srv)]
  MSG 3  ESP32 -> GW  [Sig_dev(H_cli)][HMAC(K_confirm, "VPN-v1|CLIENT-CONFIRM" || H_cli) 32]
  MSG 4  GW -> ESP32  "AUTH_OK\\n" || HMAC(K_confirm, "VPN-v1|SERVER-CONFIRM" || H_cli)   or "AUTH_NO\\n"
  H_srv = SHA-256("VPN-v1|SERVER|" || MSG1 || N_srv || server share)
  H_cli = SHA-256("VPN-v1|CLIENT|" || MSG1 || MSG2)

Behaviour kept from the original: a bad MSG 1 (version, suite, device ID) or an unregistered device
closes the connection without a verdict; a missing, invalid or late MSG 3 is answered with AUTH_NO.
"""
from .messages import (ClientHello, HelloError, build_server_proof, build_verdict, client_transcript_digest,
                       device_id_field, parse_client_hello, server_transcript_digest, split_client_proof)
from .responder import HandshakeResponder, HandshakeResult

__all__ = ["ClientHello", "HelloError", "build_server_proof", "build_verdict", "client_transcript_digest",
           "device_id_field", "parse_client_hello", "server_transcript_digest", "split_client_proof",
           "HandshakeResponder", "HandshakeResult"]
