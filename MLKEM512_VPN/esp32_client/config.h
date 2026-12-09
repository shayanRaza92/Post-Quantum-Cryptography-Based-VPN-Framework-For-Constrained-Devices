#ifndef VPN_CONFIG_H
#define VPN_CONFIG_H

#include <Arduino.h>

// --- Wi-Fi Network Credentials ---
const char* const WIFI_SSID     = "Redmi 13C";     // Name of your Wi-Fi network
const char* const WIFI_PASSWORD = "92144444";      // Password of your Wi-Fi network

// --- Server Network Settings ---
const char* const GATEWAY_IP      = "10.190.71.253";   // IP address of your laptop running the server
const uint16_t    GATEWAY_PORT    = 9200;             // This VPN's gateway port (classical VPN: 9000)

// --- Protocol Version & Algorithm Identifiers ---
const uint8_t PROTOCOL_VERSION    = 0x01; // Protocol Version 1
const uint8_t ALGORITHM_ID        = 0x02; // Suite 2: Ed25519-Auth + ML-KEM-512-KEX (FIPS 203) + HKDF-SHA256

// --- Device Identity Name ---
const char* const DEVICE_ID       = "esp32-01"; // Device ID: the gateway uses it to find this device's registered public key

// --- Protocol Packet Sizes and Tokens (4-Way Mutual Auth with Ed25519 & Ephemeral ML-KEM-512 KEX) ---
const size_t DEVICE_ID_LENGTH        = 16;   // Fixed 16-byte buffer for device ID packet
const size_t CHALLENGE_NONCE_LENGTH  = 32;   // 32-byte fresh random challenge nonce
const size_t KEM_PUBLIC_KEY_LENGTH   = 800;  // 800-byte NIST FIPS 203 ML-KEM-512 encapsulation key (ek)
const size_t KEM_SECRET_KEY_LENGTH   = 1632; // 1,632-byte NIST FIPS 203 ML-KEM-512 decapsulation key (dk)
const size_t KEM_CIPHERTEXT_LENGTH   = 768;  // 768-byte NIST FIPS 203 ML-KEM-512 ciphertext (ct)
const size_t KEM_SHARED_SECRET_LENGTH= 32;   // 32-byte ML-KEM shared secret (K)
const size_t KEY_CONFIRM_LENGTH      = 32;   // 32-byte HMAC-SHA256 key confirmation tag
const size_t PUBLIC_KEY_LENGTH       = 32;   // 32-byte Ed25519 public key
const size_t SIGNATURE_LENGTH        = 64;   // 64-byte Ed25519 signature

const size_t MSG1_CLIENT_HELLO_SIZE  = 850;  // 1B Ver + 1B AlgID + 16B ID + 32B Nonce + 800B ML-KEM-512 ek
const size_t MSG2_SERVER_PROOF_SIZE  = 864;  // 32B Nonce + 768B ML-KEM-512 ct + 64B Ed25519 Signature
const size_t MSG3_CLIENT_PROOF_SIZE  = 96;   // 64B Ed25519 Signature + 32B Key Confirmation Tag
const size_t MSG4_AUTH_VERDICT_SIZE  = 40;   // 8B "AUTH_OK\n" token + 32B Server Confirmation Tag
const size_t MSG4_TOKEN_ONLY_SIZE    = 8;    // 8B "AUTH_NO\n" error token

// Transcript sizes (label 14B is prepended to each)
const size_t SERVER_TRANSCRIPT_SIZE  = 14 + MSG1_CLIENT_HELLO_SIZE + CHALLENGE_NONCE_LENGTH + KEM_CIPHERTEXT_LENGTH; // 1,664 B
const size_t CLIENT_TRANSCRIPT_SIZE  = 14 + MSG1_CLIENT_HELLO_SIZE + MSG2_SERVER_PROOF_SIZE;                         // 1,728 B

// --- Pinned Server Ed25519 Public Key (32 Bytes) ---
// The same gateway identity as Non_PQC_VPN (same SERVER_PRIVATE_SEED_HEX in laptop_server/config.py):
// only the key exchange changed, from X25519 to ML-KEM-512.
const uint8_t TRUSTED_GATEWAY_PUBLIC_KEY[32] = {
  0x19, 0x1a, 0x24, 0x2d, 0xdd, 0x26, 0x7e, 0x20,
  0x58, 0x8d, 0x07, 0x6b, 0x12, 0xf4, 0x4c, 0x83,
  0x4f, 0xdd, 0xc7, 0xc5, 0x3d, 0x86, 0x78, 0x92,
  0x2e, 0xb1, 0x77, 0x59, 0xb1, 0x76, 0x73, 0xba
};

// --- In-Tunnel Rekeying ---
// The ESP32 replaces the tunnel keys with a fresh key exchange inside the encrypted tunnel after
// this many messages or this much time with the same keys, whichever comes first. The gateway
// closes the tunnel if a device goes past the gateway's hard limits (2000 messages / 600 s per key).
// For a live demo, set REKEY_AFTER_MESSAGES to e.g. 10 to see a rekey every ~15 seconds.
const uint32_t      REKEY_AFTER_MESSAGES      = 1000;    // After 1,000 messages the keys are replaced
const unsigned long REKEY_AFTER_MS            = 300000;  // 5 minutes (reached first at one ping / 1.5 s)
const unsigned long REKEY_MIN_AGE_MS          = 6000;    // Never rekey sooner (gateway refuses < 5 s)
const unsigned long REKEY_RESPONSE_TIMEOUT_MS = 10000;   // Gateway must answer a REKEY_REQ within 10 s

// --- System Benchmark Mode (see FYP/Benchmarking/4_whole_vpn/README.md) ---
// 1 = after Wi-Fi connects, run the end-to-end benchmark once instead of the normal VPN loop.
// Start the gateway with:  (the benchmark scripts cover Non_PQC_VPN and PQC_VPN only)
#define BENCHMARK_MODE 0
const uint16_t      BENCH_ECHO_PORT        = 9001;   // Plain TCP echo on the laptop (no-VPN baseline)
const int           BENCH_HANDSHAKES       = 100;    // Handshakes to time in test B2
const unsigned long BENCH_HANDSHAKE_GAP_MS = 2200;   // Keeps under the gateway's 5-connections-per-10-s limit
const unsigned long BENCH_THROUGHPUT_MS    = 30000;  // Duration of each throughput test (B4a, B4b)
const int           BENCH_LATENCY_PAIRS    = 200;    // B3: plain/VPN round trips per size, measured alternately
const int           BENCH_PIPELINE_WINDOW  = 8;      // B4a: messages in flight before waiting for ACKs
const unsigned long BENCH_FIXED_RATE_INTERVAL_MS = 40; // B4b: one 512-byte message every 40 ms (102.4 kbps)
const int           BENCH_REKEY_RUNS       = 20;     // B5: number of timed rekeys

#endif // VPN_CONFIG_H
