"""
Protocol constants: the wire format of the sequence diagram. These are NOT settings. Changing any
of them would break the ESP32 firmware, so they cannot be edited from the dashboard.

Values are identical in Non_PQC_VPN/laptop_server/config.py, MLKEM512_VPN/laptop_server/config.py,
secure_tunnel.py and both esp32_client/config.h files (tests/core/test_config.py checks this).
Algorithm-dependent sizes (keys, signatures, ciphertexts) come from the algorithm registry.
"""

PROTOCOL_VERSION = 0x01

# --- Handshake (phase 1) ---
DEVICE_ID_LENGTH = 16            # fixed-width, zero-padded device ID in MSG 1
CHALLENGE_NONCE_LENGTH = 32      # N_cli (MSG 1) and N_srv (MSG 2)
KEY_CONFIRM_LENGTH = 32          # HMAC-SHA256 key confirmation tag (MSG 3, MSG 4)
AUTH_OK_TOKEN = b"AUTH_OK\n"     # MSG 4 verdict, followed by the server confirmation tag
AUTH_FAIL_TOKEN = b"AUTH_NO\n"   # MSG 4 rejection (8 bytes, no tag)
MSG1_HEADER_LENGTH = 1 + 1 + DEVICE_ID_LENGTH + CHALLENGE_NONCE_LENGTH   # Ver + Alg + ID + N_cli
MSG4_SIZE = len(AUTH_OK_TOKEN) + KEY_CONFIRM_LENGTH                       # 40 bytes

# --- Domain-separation labels ---
SERVER_TRANSCRIPT_LABEL = b"VPN-v1|SERVER|"
CLIENT_TRANSCRIPT_LABEL = b"VPN-v1|CLIENT|"
CLIENT_CONFIRM_LABEL = b"VPN-v1|CLIENT-CONFIRM|"
SERVER_CONFIRM_LABEL = b"VPN-v1|SERVER-CONFIRM|"
KEY_DERIVATION_INFO = b"VPN-v1|KEY-DERIVATION"
SA_BIND_LABEL = b"VPN-v1|SA-BIND|"
REKEY_INFO = b"VPN-v1|REKEY"

# --- AES-256-GCM tunnel frames (phases 3 and 4) ---
FRAME_LENGTH_FIELD = 2           # [2B LEN]
FRAME_SEQUENCE_FIELD = 8         # [8B SEQ]
FRAME_HEADER_SIZE = FRAME_LENGTH_FIELD + FRAME_SEQUENCE_FIELD
GCM_TAG_SIZE = 16
FRAME_TYPE_SIZE = 1              # plaintext starts with a 1-byte message type
REKEY_EPOCH_SIZE = 4             # REKEY_REQ / REKEY_RESP payload starts with a 4-byte epoch
MAX_PLAINTEXT = 1024             # TYPE byte + payload
FRAME_OVERHEAD = FRAME_HEADER_SIZE + FRAME_TYPE_SIZE + GCM_TAG_SIZE      # 27 bytes per frame

MSG_DATA = 0x01
MSG_REKEY_REQ = 0x02
MSG_REKEY_RESP = 0x03

# --- ESP32 firmware behaviour the gateway settings must stay compatible with (esp32_client/) ---
FIRMWARE_PING_INTERVAL_S = 1.5          # one status ping every 1.5 s
FIRMWARE_REKEY_AFTER_MESSAGES = 1000    # REKEY_AFTER_MESSAGES
FIRMWARE_REKEY_AFTER_S = 300.0          # REKEY_AFTER_MS
FIRMWARE_REKEY_MIN_AGE_S = 6.0          # REKEY_MIN_AGE_MS
