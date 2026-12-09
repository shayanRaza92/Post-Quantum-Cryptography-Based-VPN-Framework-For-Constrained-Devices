# OpenVPN 2.7.10 source vs the ESP32 compiler (overview)

| Compiler | Crypto backend | Files | Pass 1: compiled | Pass 2: compiled | Headers missing | Functions missing | Hidden by name clash | Undeclared identifiers |
|---|---|---|---|---|---|---|---|---|
| [xtensa-esp-elf-gcc.exe / ESP-IDF 5.5.5](mbedtls/summary.md) | mbedtls | 22 | 0 | 6 | 14 | 28 | 17 | 77 |
| [xtensa-esp-elf-gcc.exe / ESP-IDF 5.5.5](openssl/summary.md) | openssl | 22 | 0 | 4 | 34 | 172 | 28 | 147 |
