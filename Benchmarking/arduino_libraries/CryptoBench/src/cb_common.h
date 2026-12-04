// cb_common.h - set-up shared by all algorithm files: mbedTLS random generator, libsodium, SHA-256.
#pragma once
#include <Arduino.h>
#include <sodium.h>
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/sha256.h"
#include "mbedtls/version.h"

static mbedtls_entropy_context cb_entropy;
static mbedtls_ctr_drbg_context cb_drbg;
static bool cb_crypto_ready = false;

// Safe to call many times; every known-answer test calls it first.
static bool cb_crypto_init() {
  if (cb_crypto_ready) return true;
  mbedtls_entropy_init(&cb_entropy);
  mbedtls_ctr_drbg_init(&cb_drbg);
  static const char pers[] = "fyp-cryptobench";
  if (mbedtls_ctr_drbg_seed(&cb_drbg, mbedtls_entropy_func, &cb_entropy, (const unsigned char*)pers,
                            sizeof(pers) - 1) != 0) return false;
  if (sodium_init() < 0) return false;
  cb_crypto_ready = true;
  return true;
}

static inline void cb_sha256(const uint8_t* in, size_t len, uint8_t out[32]) {
  mbedtls_sha256(in, len, out, 0);
}

static void cb_meta_common_libs() {
  Serial.printf("META,mbedtls,%s\n", MBEDTLS_VERSION_STRING);
  Serial.printf("META,libsodium,%s\n", sodium_version_string());
}
