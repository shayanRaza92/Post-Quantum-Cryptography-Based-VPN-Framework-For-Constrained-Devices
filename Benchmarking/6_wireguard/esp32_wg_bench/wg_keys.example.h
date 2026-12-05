#pragma once
// Example only. laptop/setup_wireguard.sh writes the real file, wg_keys.h, next to this one.
// wg_keys.h holds a private key, so it is in .gitignore and must never be committed.
// Both values are base64 WireGuard keys (44 characters ending in '=').

const char* const WG_ESP32_PRIVATE_KEY  = "REPLACE_WITH_ESP32_PRIVATE_KEY=";   // laptop/keys/esp32.key
const char* const WG_SERVER_PUBLIC_KEY  = "REPLACE_WITH_LAPTOP_PUBLIC_KEY=";   // laptop/keys/laptop.pub
