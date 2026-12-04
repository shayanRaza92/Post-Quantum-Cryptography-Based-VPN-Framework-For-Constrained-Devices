// auth_classical.ino - classical signature benchmark for the Non-PQC VPN (corrected method).
// Ed25519 (libsodium), ECDSA P-256 and RSA-3072 (mbedTLS), on one ESP32, measured the same way:
// 1,000 timed runs per operation (RSA key generation: 30), every run signs a different 64-byte
// message, each algorithm must pass its known-answer test first. Method: CryptoBench.h.
//
// Arduino IDE: Board "ESP32 Dev Module", CPU Frequency "240MHz (WiFi/BT)".
// Needs the CryptoBench library (copied to ~/Arduino/libraries, see FYP/Benchmarking/README.md).
// Takes about 25 minutes. Save the output, from the FYP/Benchmarking folder:
//   ../.venv/bin/python capture_esp32_bench.py --port /dev/ttyUSB0 --out 1_authentication/results --name auth_classical_run1 --timeout 60
#define CB_SKETCH_NAME "auth_classical (Ed25519, ECDSA-P256, RSA-3072)"
#define CB_SIG_ED25519
#define CB_SIG_ECDSA_P256
#define CB_SIG_RSA3072
#include <sodium.h>
#include <CryptoBench.h>
#include <cb_sig_algs.h>

const CbAlg* const CB_ALGS[] = {&CB_ED25519, &CB_ECDSA_P256, &CB_RSA3072};
const int CB_ALG_COUNT = sizeof(CB_ALGS) / sizeof(CB_ALGS[0]);

static void meta() { cb_meta_common_libs(); }

void setup() { cb_main(meta); }
void loop() { delay(10000); }
