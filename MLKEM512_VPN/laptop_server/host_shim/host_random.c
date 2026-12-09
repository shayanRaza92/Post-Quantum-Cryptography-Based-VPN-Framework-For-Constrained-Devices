/*
 * host_random.c - esp_fill_random() for the laptop build (Linux, macOS, Windows).
 *
 * Fills the buffer from the operating system's CSPRNG:
 *   - Linux / macOS: getentropy(), limited to 256 bytes per call.
 *   - Windows (MinGW / MSYS2): BCryptGenRandom() with the system-preferred RNG.
 * esp_fill_random() has no way to report an error, so if the OS RNG ever fails
 * we abort instead of returning predictable bytes.
 */
#define _DEFAULT_SOURCE  /* glibc: expose getentropy() under -std=c99 */
#include <stdint.h>
#include <stdlib.h>
#include "esp_random.h"

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>

void esp_fill_random(void *buf, size_t len) {
  uint8_t *out = (uint8_t *)buf;
  while (len > 0) {
    ULONG n = len > 0x10000 ? 0x10000 : (ULONG)len;
    if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, out, n,
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
      abort();
    }
    out += n;
    len -= n;
  }
}

#else
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif

void esp_fill_random(void *buf, size_t len) {
  uint8_t *out = (uint8_t *)buf;
  while (len > 0) {
    size_t n = len > 256 ? 256 : len;
    if (getentropy(out, n) != 0) {
      abort();
    }
    out += n;
    len -= n;
  }
}
#endif
