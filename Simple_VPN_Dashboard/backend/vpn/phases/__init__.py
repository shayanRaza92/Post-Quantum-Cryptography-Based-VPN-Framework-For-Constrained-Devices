"""
One module per phase of the sequence diagram (Non_PQC_VPN / PQC_VPN sequence_diagram.png):

  phase 0  connection            TCP accept, per-IP rate limit, handshake slots, deadline reads
  phase 1  authentication        registered-key lookup, gateway signature, device signature check
           key_exchange          X25519 / ML-KEM-512 response, HKDF -> K_confirm, K_session
           handshake             MSG 1-4 wire format, transcripts, key confirmation (uses the two above)
  phase 2  security_association  TH, SPI, K_c2s / K_s2c bound to the handshake
  phase 3  data_tunnel           AES-256-GCM frames, sequence numbers, encrypted ACKs
  phase 4  rekeying              in-tunnel key exchange started by the ESP32, rekey policy
  phase 5  teardown              why and when a session is closed

Every module reports what it does as structured events (vpn.core.events) through a
SessionContext. None of them prints, and none of them puts key material in an event.
"""
