// kex_mlkem_levels.ino - key-exchange benchmark, step 3: the three ML-KEM levels.
// ML-KEM-512, -768 and -1024 (MLKEM_Levels: the same mlkem-native v2.1.0 code as the VPN, all
// three levels in one build), with X25519 as the classical reference, on one ESP32.
// Every algorithm is timed as keygen / respond / finish with a fresh key pair in every run,
// 1,000 runs each; both sides must end with the same secret in every run. Method: CryptoBench.h.
//
// Arduino IDE: Board "ESP32 Dev Module", CPU Frequency "240MHz (WiFi/BT)".
// Needs the CryptoBench and MLKEM_Levels libraries (copied to ~/Arduino/libraries, see FYP/Benchmarking/README.md).
// Takes about 4 minutes. Save the output, from the FYP/Benchmarking folder:
//   ../.venv/bin/python capture_esp32_bench.py --port /dev/ttyUSB0 --out 2_key_exchange/results --name kex_mlkem_levels_run1 --timeout 20
#define CB_SKETCH_NAME "kex_mlkem_levels (X25519, ML-KEM-512/768/1024)"
#define CB_KEX_X25519
#define CB_KEX_MLKEM_LEVELS
#include <sodium.h>
#include <MLKEM_Levels.h>
#include <CryptoBench.h>
#include <cb_kex_algs.h>

const CbAlg* const CB_ALGS[] = {&CB_X25519, &CB_MLKEM512, &CB_MLKEM768, &CB_MLKEM1024};
const int CB_ALG_COUNT = sizeof(CB_ALGS) / sizeof(CB_ALGS[0]);

static void meta() {
  cb_meta_common_libs();
  Serial.println("META,mlkem_native,v2.1.0 (MLKEM_Levels library, portable C, multi-level build)");
}

void setup() { cb_main(meta); }
void loop() { delay(10000); }
