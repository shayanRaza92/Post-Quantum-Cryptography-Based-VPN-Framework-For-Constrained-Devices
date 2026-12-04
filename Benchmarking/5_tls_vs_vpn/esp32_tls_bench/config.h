#pragma once
// Settings for the ESP32 TLS benchmark. Put the placeholders back before committing.

const char* const WIFI_SSID     = "Redmi 13C";
const char* const WIFI_PASSWORD = "92144444";
const char* const SERVER_IP     = "192.168.1.35";   // laptop running laptop/build/tls_server
const uint16_t    TLS_PORT      = 9100;               // mutual TLS 1.3 echo
const uint16_t    ECHO_PORT     = 9101;               // plain TCP echo (no-encryption baseline)

// 1 = post-quantum TLS: ML-KEM-512 + ML-DSA-44 certificates (compare with PQC_VPN)
// 0 = classical TLS:    X25519 + Ed25519 certificates       (compare with Non_PQC_VPN)
// The laptop server must run in the same mode (--mode pqc / --mode classical).
#define TLS_MODE_PQC 0

// Same counts as the VPN benchmark (4_whole_vpn), so the results line up
const int           BENCH_CRYPTO_RUNS      = 100;   // T1: runs per crypto operation
const int           BENCH_HANDSHAKES       = 100;   // T2: full handshakes
const unsigned long BENCH_HANDSHAKE_GAP_MS = 2200;  // T2: pause between handshakes, the same as the VPN test (B2)
const int           BENCH_LATENCY_PAIRS    = 200;   // T3: plain/TLS round trips per size, measured alternately
const unsigned long IO_TIMEOUT_MS          = 5000;  // give up on a read after this long
