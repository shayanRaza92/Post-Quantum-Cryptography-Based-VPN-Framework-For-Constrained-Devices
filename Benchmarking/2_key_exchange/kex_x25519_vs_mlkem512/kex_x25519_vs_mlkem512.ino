// kex_x25519_vs_mlkem512.ino - key-exchange benchmark, step 2: what the VPN changed.
// X25519 (libsodium, the classical VPN) against ML-KEM-512 (the PQC VPN's own MLKEM512 library),
// on one ESP32. Both timed as keygen / respond / finish with a fresh key pair in every run,
// 1,000 runs each; both sides must end with the same secret in every run. Method: CryptoBench.h.
// In the VPN the ESP32 does keygen and finish; the gateway does respond.
//
// Arduino IDE: Board "ESP32 Dev Module", CPU Frequency "240MHz (WiFi/BT)".
// Needs the CryptoBench and MLKEM512 libraries (copied to ~/Arduino/libraries, see FYP/Benchmarking/README.md).
// Takes about 2 minutes. Save the output, from the FYP/Benchmarking folder:
//   ../.venv/bin/python capture_esp32_bench.py --port /dev/ttyUSB0 --out 2_key_exchange/results --name kex_x25519_vs_mlkem512_run1 --timeout 20
#define CB_SKETCH_NAME "kex_x25519_vs_mlkem512 (X25519 vs ML-KEM-512)"
#define CB_KEX_X25519
#define CB_KEX_MLKEM512_VPN
#include <sodium.h>
#include <MLKEM512.h>
#include <CryptoBench.h>
#include <cb_kex_algs.h>

const CbAlg* const CB_ALGS[] = {&CB_X25519, &CB_MLKEM512_VPN};
const int CB_ALG_COUNT = sizeof(CB_ALGS) / sizeof(CB_ALGS[0]);

static void meta() {
  cb_meta_common_libs();
  Serial.println("META,mlkem_native,v2.1.0 (VPN MLKEM512 library, portable C)");
}

void setup() { cb_main(meta); }
void loop() { delay(10000); }
