// kex_classical.ino - key-exchange benchmark, step 1: the classical algorithms.
// X25519 (libsodium, as in the classical VPN), ECDH P-256 and DH-3072 (mbedTLS), on one ESP32.
// Every algorithm is timed as keygen / respond / finish with a fresh key pair in every run,
// 1,000 runs each; both sides must end with the same secret in every run. Method: CryptoBench.h.
// This test runs on the ESP32 alone (no Wi-Fi). The Wi-Fi exchange with the gateway is measured
// separately (4_whole_vpn: the full VPN handshake over Wi-Fi).
//
// Arduino IDE: Board "ESP32 Dev Module", CPU Frequency "240MHz (WiFi/BT)".
// Needs the CryptoBench library (copied to ~/Arduino/libraries, see FYP/Benchmarking/README.md).
// Takes about 35 minutes. Save the output, from the FYP/Benchmarking folder:
//   ../.venv/bin/python capture_esp32_bench.py --port /dev/ttyUSB0 --out 2_key_exchange/results --name kex_classical_run1 --timeout 70
#define CB_SKETCH_NAME "kex_classical (X25519, ECDH-P256, DH-3072)"
#define CB_KEX_X25519
#define CB_KEX_ECDH_P256
#define CB_KEX_DH3072
#include <sodium.h>
#include <CryptoBench.h>
#include <cb_kex_algs.h>

const CbAlg* const CB_ALGS[] = {&CB_X25519, &CB_ECDH_P256, &CB_DH3072};
const int CB_ALG_COUNT = sizeof(CB_ALGS) / sizeof(CB_ALGS[0]);

static void meta() { cb_meta_common_libs(); }

void setup() { cb_main(meta); }
void loop() { delay(10000); }
