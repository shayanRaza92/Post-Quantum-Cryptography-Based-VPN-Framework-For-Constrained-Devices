# strongSwan 6.1.0: the 20 source files given to the ESP32 compiler

These are **unmodified copies** of the strongSwan 6.1.0 files that `../compile_on_esp32.py` compiled with the ESP32 compiler. They are kept here for reference, so a reader can see exactly what was tested. Folder layout as in the strongSwan tree (`src/...`).

* No Arduino sketch (`.ino`) is involved. strongSwan is a C program, and each `.c` file was handed straight to the ESP32 compiler (`xtensa-esp-elf-gcc` 14.2.0 from arduino-esp32 core 3.3.12, ESP-IDF 5.5.5) with the ESP-IDF headers and the flag files the Arduino IDE build uses.
* `config.h` is the file strongSwan's `./configure` generated on Linux (Alpine). `compile_on_esp32.py` includes it, after undefining `HAVE_INT128` (the ESP32 is 32-bit).
* These files **cannot be compiled on their own**: they include many other strongSwan headers from the full tree. To rerun the test, get the full tree with `../get_strongswan_source.sh` (checksum-verified download and the same configure), then run `python ../compile_on_esp32.py <tree>`.
* Source: https://download.strongswan.org/strongswan-6.1.0.tar.bz2 (MD5 `c789d4f7389057b6c99860bf1e52ed1e` as published, SHA-256 `fe6c97481298767213cfc2e9a1da29fdd8018d481ff4cb9cf0283099654f20d4`).

**License.** strongSwan is free software under the GNU General Public License version 2 or later. Each file keeps its original copyright header. `COPYING` (the GPL text) and `LICENSE` (strongSwan's license notes) are copied from the same release.
