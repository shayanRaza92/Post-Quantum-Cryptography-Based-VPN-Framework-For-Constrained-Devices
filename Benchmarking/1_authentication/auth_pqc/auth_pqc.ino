// auth_pqc.ino - signature benchmark for the PQC VPN (corrected method).
// Ed25519 (libsodium) against ML-DSA-44 (the VPN's own MLDSA44 library), on one ESP32, measured
// the same way: 1,000 timed runs per operation, every run signs a different 64-byte message,
// each algorithm must pass its known-answer test first. Method: CryptoBench.h.
//
// Arduino IDE: Board "ESP32 Dev Module", CPU Frequency "240MHz (WiFi/BT)".
// Needs the CryptoBench and MLDSA44 libraries (copied to ~/Arduino/libraries, see FYP/Benchmarking/README.md).
// Takes about 3 minutes. Save the output, from the FYP/Benchmarking folder:
//   ../.venv/bin/python capture_esp32_bench.py --port /dev/ttyUSB0 --out 1_authentication/results --name auth_pqc_run1 --timeout 30
#define CB_SKETCH_NAME "auth_pqc (Ed25519 vs ML-DSA-44)"
#define CB_SIG_ED25519
#define CB_SIG_MLDSA44
#include <sodium.h>
#include <MLDSA44.h>
#include <CryptoBench.h>
#include <cb_sig_algs.h>

const CbAlg* const CB_ALGS[] = {&CB_ED25519, &CB_MLDSA44};
const int CB_ALG_COUNT = sizeof(CB_ALGS) / sizeof(CB_ALGS[0]);

static void meta() {
  cb_meta_common_libs();
  Serial.println("META,mldsa_native,v2.1.0 (VPN MLDSA44 library, portable C, MLD_CONFIG_REDUCE_RAM)");
}

void setup() { cb_main(meta); }
void loop() { delay(10000); }
