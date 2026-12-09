from pathlib import Path  # Helps safely find file paths regardless of the operating system

# --- Network Configuration ---
HOST = "10.190.71.253"           # Listen on all network adapters (Wi-Fi, Ethernet, localhost)
PORT = 9200                # Port of this gateway (classical VPN: 9000), so both can run at once
HANDSHAKE_TIMEOUT = 15.0   # Overall seconds allowed for an incoming client to complete the handshake
TUNNEL_IDLE_TIMEOUT = 30.0 # Inactivity timeout in seconds before closing an idle authenticated tunnel

# --- Protocol Version & Algorithm Identifiers ---
PROTOCOL_VERSION = 0x01    # Protocol Version 1
ALGORITHM_ID = 0x02        # Suite 2: Ed25519-Auth + ML-KEM-512-KEX (FIPS 203) + HKDF-SHA256

# --- Protocol Packet Sizes and Tokens (4-Way Mutual Auth with Ed25519 & Ephemeral ML-KEM-512 KEX) ---
DEVICE_ID_LENGTH = 16         # ESP32 sends a 16-byte fixed-width name string (e.g. "esp32-01")
CHALLENGE_NONCE_LENGTH = 32   # 32-byte fresh random challenge number
KEM_PUBLIC_KEY_LENGTH = 800   # NIST FIPS 203 ML-KEM-512 encapsulation key ek (800 bytes)
KEM_SECRET_KEY_LENGTH = 1632  # NIST FIPS 203 ML-KEM-512 decapsulation key dk (1,632 bytes)
KEM_CIPHERTEXT_LENGTH = 768   # NIST FIPS 203 ML-KEM-512 ciphertext ct (768 bytes)
KEM_SHARED_SECRET_LENGTH = 32 # ML-KEM shared secret K (32 bytes)
KEY_CONFIRM_LENGTH = 32       # 32-byte HMAC-SHA256 key confirmation tag
PUBLIC_KEY_LENGTH = 32        # Ed25519 public key length (32 bytes)
SIGNATURE_LENGTH = 64         # Ed25519 signature length (64 bytes)

MSG1_CLIENT_HELLO_SIZE = 850   # 1B Ver + 1B AlgID + 16B ID + 32B Nonce + 800B ML-KEM-512 ek
MSG2_SERVER_PROOF_SIZE = 864   # 32B Nonce + 768B ML-KEM-512 ct + 64B Ed25519 Signature
MSG3_CLIENT_PROOF_SIZE = 96    # 64B Ed25519 Signature + 32B Key Confirmation Tag
MSG4_AUTH_VERDICT_SIZE = 40    # 8B "AUTH_OK\n" token + 32B Server Confirmation Tag
AUTH_OK_TOKEN = b"AUTH_OK\n"   # 8-byte confirmation token
AUTH_FAIL_TOKEN = b"AUTH_NO\n" # 8-byte rejection token (sent when client proof fails)

# --- Transcript Role Labels (domain separation) ---
SERVER_TRANSCRIPT_LABEL = b"VPN-v1|SERVER|"
CLIENT_TRANSCRIPT_LABEL = b"VPN-v1|CLIENT|"
CLIENT_CONFIRM_LABEL = b"VPN-v1|CLIENT-CONFIRM|"
SERVER_CONFIRM_LABEL = b"VPN-v1|SERVER-CONFIRM|"
KEY_DERIVATION_INFO = b"VPN-v1|KEY-DERIVATION"

# --- Handshake DoS Limits ---
MAX_CONCURRENT_HANDSHAKES = 8     # Max sessions handshaking at the same time (global)
RATE_LIMIT_WINDOW_SEC = 10.0      # Sliding window for per-IP rate limiting
RATE_LIMIT_MAX_PER_IP = 5         # Max new connections per IP within the window
MAX_HANDSHAKES_PER_IP = 2         # Max simultaneous in-progress handshakes from one IP
                                  # (stops one host from holding every global handshake slot)

# --- Multi-Device Tunnel Limits ---
ALLOWLIST_RECHECK_INTERVAL = 5.0  # Seconds between re-checks that a live tunnel's registered key still exists (revocation)
TUNNEL_POLL_INTERVAL = 1.0        # Socket read timeout inside the tunnel loop (drives the checks above)

# --- In-Tunnel Rekeying Policy (enforced per device; the ESP32 rekeys at 1000 messages / 300 s) ---
REKEY_MAX_MESSAGES = 2000         # Max frames a device may send with one key; more => close that session
REKEY_MAX_SECONDS = 600.0         # Max age of one key; older => close that session
REKEY_MIN_INTERVAL = 5.0          # Rekey requests closer together than this => close (stops rekey flooding)

# --- Paths to Allowlist File & Native mlkem-native Shared Library ---
# Build it with ./build_native_libs.sh
ALLOWLIST_FILE = Path(__file__).parent / "authorized_devices.json"
MLKEM512_SO_PATH = Path(__file__).parent / "libmlkem512.so"

# --- Server Identity Configuration ---
# Fixed 32-byte secret seed of the gateway's Ed25519 key (the same gateway identity as Non_PQC_VPN)
SERVER_PRIVATE_SEED_HEX = "c765812d5a94054cbbead0e4335b248329891fbc0343fbee337d2399db1186fb"
