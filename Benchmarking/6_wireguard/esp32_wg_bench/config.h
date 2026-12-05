#pragma once
// Settings for the ESP32 WireGuard benchmark. Put the placeholders back before committing.
// The WireGuard keys are NOT here: laptop/setup_wireguard.sh writes them to wg_keys.h (not committed).

const char* const WIFI_SSID     = "YOUR_WIFI_NAME";
const char* const WIFI_PASSWORD = "YOUR_WIFI_PASSWORD";

// The laptop's Wi-Fi IP. It is used twice:
//   * as the destination of the "no VPN" measurements (plain UDP/TCP straight to the laptop), and
//   * as the WireGuard endpoint (where the encrypted UDP packets go, port WG_PORT).
// setup_wireguard.sh prints this address.
const char* const SERVER_LAN_IP = "YOUR_LAPTOP_IP";

// Addresses inside the tunnel. The laptop is 10.8.0.1, the ESP32 is 10.8.0.2 (see setup_wireguard.sh).
// Sending to SERVER_WG_IP goes through WireGuard; sending to SERVER_LAN_IP does not.
const char* const SERVER_WG_IP = "10.8.0.1";
const char* const ESP32_WG_IP  = "10.8.0.2";
const uint16_t    WG_PORT      = 51820;

// laptop/echo_server.py listens on these ports on every address (so both paths reach the same program)
const uint16_t TCP_ECHO_PORT  = 9201;   // TCP echo:  round-trip time
const uint16_t UDP_ECHO_PORT  = 9202;   // UDP echo:  round-trip time, and the "tunnel is up" probe
const uint16_t TCP_SINK_PORT  = 9203;   // TCP sink:  bulk upload speed
const uint16_t UDP_SINK_PORT  = 9204;   // UDP sink:  packet rate and loss
const uint16_t LOCAL_UDP_PORT = 9300;   // the ESP32's own UDP port

// WireGuard needs the real time: every handshake carries a timestamp, and the laptop rejects one
// that is not newer than the last one it accepted from this ESP32. So the ESP32 gets the time first.
const char* const NTP_SERVER = "pool.ntp.org";

// 1 = normal run (with and without WireGuard).
// 0 = build WITHOUT the WireGuard library. Runs only the plain measurements and T7. Use it once, to
//     measure how much flash and RAM the library itself costs (compare T7 of both builds).
#define WG_ENABLED 1

// 1 = T1 times the WireGuard library's own X25519 and ChaCha20-Poly1305 code.
// If the sketch does not link ("undefined reference to x25519" or similar), set this to 0:
// the library version you installed names its crypto functions differently. Everything else still runs.
#define WG_BENCH_LIB_CRYPTO 1

// Written into the log so the run records what was used (fill in what you installed)
const char* const WG_LIBRARY_NAME = "WireGuard-ESP32 (ciniml) 0.1.5";

// Counts. The same as the VPN and TLS benchmarks where the test is the same, so the results line up.
const int           BENCH_CRYPTO_RUNS        = 100;    // T1: runs per crypto operation
const int           BENCH_HANDSHAKES         = 100;    // T2: tunnel set up and torn down this many times
const unsigned long BENCH_HANDSHAKE_GAP_MS   = 2200;   // T2: pause between them (same as the VPN test B2)
const unsigned long WG_TUNNEL_UP_TIMEOUT_MS  = 10000;  // T2: give up on one tunnel set-up after this long
const unsigned long WG_PROBE_INTERVAL_MS     = 10;     // T2: how often the "is the tunnel up?" probe is sent
const int           BENCH_LATENCY_PAIRS      = 200;    // T3: round trips per size and path
const int           BENCH_THROUGHPUT_REPS    = 5;      // T4: repetitions of each throughput test per path
const uint32_t      TCP_BULK_BYTES           = 262144; // T4: bytes uploaded per TCP test (256 KB)
const uint32_t      UDP_BLAST_PACKETS        = 2000;   // T4: UDP packets per blast
const int           UDP_BLAST_SIZE           = 1000;   // T4: bytes per UDP packet (fits the tunnel MTU of 1420)
const unsigned long IO_TIMEOUT_MS            = 3000;   // give up on one reply after this long
