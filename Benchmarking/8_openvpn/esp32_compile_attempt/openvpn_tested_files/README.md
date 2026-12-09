# OpenVPN 2.7.10: the 24 source files given to the ESP32 compiler

**Unmodified copies** of the OpenVPN 2.7.10 files that `../compile_openvpn_on_esp32.py` compiled with the
ESP32 compilers, kept so a reader can see exactly what was tested. Folder layout as in the OpenVPN tree.

* 20 common files plus the two crypto back-ends: `crypto_mbedtls.c` / `ssl_mbedtls.c` (mbedTLS, the library
  the ESP32 ships) and `crypto_openssl.c` / `ssl_openssl.c` (OpenSSL, the only back-end with ML-KEM / ML-DSA).
  Each combination compiles 22 files.
* `config_mbedtls.h` / `config_openssl.h` are the `config.h` files OpenVPN's `./configure` generated on Linux
  (Alpine edge) with `--disable-lzo --disable-lz4 --disable-plugins --disable-dco --disable-pkcs11` and
  `--with-crypto-library=mbedtls` / `=openssl`. The compile script copies one of them to `config.h`.
* These files **cannot be compiled on their own**: they include many other OpenVPN headers. To rerun the test,
  get the full tree with `../get_openvpn_source.sh` (checksum-verified download, same configure), then run
  `python ../compile_openvpn_on_esp32.py <tree>`.
* Source: https://swupdate.openvpn.org/community/releases/openvpn-2.7.10.tar.gz
  (SHA-256 `0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63`).

**License.** OpenVPN is free software under the GNU General Public License version 2. Each file keeps its
original copyright header. `COPYING` (OpenVPN's license notes) and `COPYRIGHT.GPL` (the GPL text) are copied
from the same release.
