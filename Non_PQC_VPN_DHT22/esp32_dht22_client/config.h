#ifndef VPN_CONFIG_H
#define VPN_CONFIG_H

#include <Arduino.h>

// --- Wi-Fi Network Credentials ---
const char* const WIFI_SSID     = "YOUR_WIFI_SSID";     // Name of your Wi-Fi network
const char* const WIFI_PASSWORD = "YOUR_WIFI_PASSWORD";      // Password of your Wi-Fi network

// --- Server Network Settings ---
const char* const GATEWAY_IP      = "YOUR_LAPTOP_IP"; // IP address of your laptop running the server
const uint16_t    GATEWAY_PORT    = 9000;             // Port number the server is listening on

// --- Protocol Version & Algorithm Identifiers ---
const uint8_t PROTOCOL_VERSION    = 0x01; // Protocol Version 1
const uint8_t ALGORITHM_ID        = 0x01; // Suite 1: Ed25519-Auth + X25519-KEX + HKDF-SHA256

// --- Device Identity Name ---
const char* const DEVICE_ID       = "esp32-03"; // Device ID name sent to check the allowlist

// --- Protocol Packet Sizes and Tokens (4-Way Mutual Auth with Ephemeral X25519 Key Exchange) ---
const size_t DEVICE_ID_LENGTH        = 16;  // Fixed 16-byte buffer for device ID packet
const size_t CHALLENGE_NONCE_LENGTH  = 32;  // 32-byte fresh random challenge nonce
const size_t KEY_SHARE_LENGTH        = 32;  // 32-byte X25519 ephemeral public key share
const size_t KEY_CONFIRM_LENGTH      = 32;  // 32-byte HMAC-SHA256 key confirmation tag
const size_t SIGNATURE_LENGTH        = 64;  // 64-byte Ed25519 digital signature length

const size_t MSG1_CLIENT_HELLO_SIZE  = 82;  // 1B Ver + 1B AlgID + 16B ID + 32B Nonce + 32B X25519 Share
const size_t MSG2_SERVER_PROOF_SIZE  = 128; // 32B Nonce + 32B X25519 Share + 64B Ed25519 Signature
const size_t MSG3_CLIENT_PROOF_SIZE  = 96;  // 64B Ed25519 Signature + 32B Key Confirmation Tag
const size_t MSG4_AUTH_VERDICT_SIZE  = 40;  // 8B "AUTH_OK\n" token + 32B Server Confirmation Tag
const size_t MSG4_TOKEN_ONLY_SIZE    = 8;   // 8B "AUTH_NO\n" error token

// --- DHT22 Temperature / Humidity Sensor ---
// Wiring: DHT22 VCC -> 3.3V, GND -> GND, DATA -> DHT_PIN (with a 10k pull-up to 3.3V;
// most breakout modules already have it on board).
const uint8_t       DHT_PIN            = 4;     // GPIO connected to the DHT22 DATA pin
const unsigned long SENSOR_INTERVAL_MS = 5000;  // Time between readings sent to the server
                                                // (DHT22 needs >= 2000 ms between reads; keep this
                                                //  well below the server's 30 s tunnel idle timeout)

// --- Encrypted Tunnel Record Layer (must match laptop_server/config.py) ---
const size_t MAX_RECORD_PLAINTEXT  = 480;   // Largest payload carried by one encrypted record

// --- Pinned Server Public Key ---
// Server's fixed public key saved here so ESP32 only trusts your laptop and ignores fake servers
const uint8_t TRUSTED_GATEWAY_PUBLIC_KEY[32] = {
  0x19, 0x1a, 0x24, 0x2d, 0xdd, 0x26, 0x7e, 0x20,
  0x58, 0x8d, 0x07, 0x6b, 0x12, 0xf4, 0x4c, 0x83,
  0x4f, 0xdd, 0xc7, 0xc5, 0x3d, 0x86, 0x78, 0x92,
  0x2e, 0xb1, 0x77, 0x59, 0xb1, 0x76, 0x73, 0xba
};

#endif // VPN_CONFIG_H
