// mldsa_levels.ino - the three ML-DSA levels on the ESP32, with Ed25519 as reference.
// ML-DSA-44, -65 and -87 (MLDSA_Levels: the same mldsa-native v2.1.0 code as the VPN, all three
// levels in one build) and Ed25519 (libsodium). 1,000 timed runs per operation; every run signs
// a different 64-byte message; each algorithm must pass its known-answer test first
// (dilithium-py / RFC 8032). Method: CryptoBench.h.
//
// Arduino IDE: Board "ESP32 Dev Module", CPU Frequency "240MHz (WiFi/BT)".
// Needs the CryptoBench and MLDSA_Levels libraries (copied to ~/Arduino/libraries, see FYP/Benchmarking/README.md).
// Takes about 8 minutes. Save the output, from the FYP/Benchmarking folder:
//   ../.venv/bin/python capture_esp32_bench.py --port /dev/ttyUSB0 --out 3_mldsa_levels/results --name mldsa_levels_run1 --timeout 30
#define CB_SKETCH_NAME "mldsa_levels (Ed25519, ML-DSA-44/65/87)"
#define CB_SIG_ED25519
#define CB_SIG_MLDSA_LEVELS
#include <sodium.h>
#include <MLDSA_Levels.h>
#include <CryptoBench.h>
#include <cb_sig_algs.h>

const CbAlg* const CB_ALGS[] = {&CB_ED25519, &CB_MLDSA44_LV, &CB_MLDSA65_LV, &CB_MLDSA87_LV};
const int CB_ALG_COUNT = sizeof(CB_ALGS) / sizeof(CB_ALGS[0]);

static void meta() {
  cb_meta_common_libs();
  Serial.println("META,mldsa_native,v2.1.0 (MLDSA_Levels library, portable C, MLD_CONFIG_REDUCE_RAM, multi-level build)");
}

void setup() { cb_main(meta); }
void loop() { delay(10000); }
