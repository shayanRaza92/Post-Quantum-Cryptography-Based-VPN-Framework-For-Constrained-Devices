// strongSwan inside an Arduino sketch: can the Arduino IDE build it for the ESP32?
//
// Before opening this in the IDE, run (once):
//   python ..\prepare_sketch.py <strongswan-6.1.0 tree>
// which copies strongSwan's core library (src/libstrongswan, without its optional
// plugins and tests) into this sketch's src/ folder. The Arduino IDE compiles every
// .c file under src/, so pressing "Verify" builds strongSwan with the ESP32 compiler.
//
// The sketch itself only calls strongSwan's start-up function, which is the first
// thing charon does. It never gets that far: the build fails (see ../README.md).

extern "C" {
#include "src/libstrongswan/library.h"
}

void setup() {
  Serial.begin(115200);
  bool ok = library_init(NULL, "arduino");
  Serial.printf("strongSwan library_init: %s\n", ok ? "ok" : "failed");
}

void loop() {}
