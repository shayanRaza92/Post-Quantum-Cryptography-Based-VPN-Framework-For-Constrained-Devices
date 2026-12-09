// OpenVPN inside an Arduino sketch: can the Arduino IDE build it for the ESP32?
//
// Before opening this in the IDE, run (once), from the arduino_ide_attempt folder:
//   python prepare_sketch.py ../openvpn-2.7.10
// which copies OpenVPN's sources (src/openvpn, src/compat, include) and the
// mbedTLS config.h into this sketch's src/ folder. The Arduino IDE compiles every
// .c file under src/, so pressing "Verify" builds OpenVPN with the ESP32 compiler,
// against the mbedTLS that ships with the ESP32.
//
// The sketch only starts OpenVPN the way the command line would
// ("openvpn --config client.conf"), via start_openvpn.c. It never gets that far:
// the build fails (see ../README.md).

extern "C" int start_openvpn(void);

void setup() {
  Serial.begin(115200);
  int rc = start_openvpn();
  Serial.printf("openvpn exited with %d\n", rc);
}

void loop() {}
