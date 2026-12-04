// cb_sig_algs.h - the signature algorithms, each described for the CryptoBench harness.
//
// Turn an algorithm on by defining its macro BEFORE including this file:
//   CB_SIG_ED25519      Ed25519 (libsodium, as in both VPN clients)
//   CB_SIG_ECDSA_P256   ECDSA P-256 with SHA-256 (mbedTLS, RFC 6979 deterministic nonces)
//   CB_SIG_RSA3072      RSA-3072 PKCS#1 v1.5 with SHA-256, e = 65537 (mbedTLS)
//   CB_SIG_MLDSA44      ML-DSA-44 (the PQC VPN's own MLDSA44 library, mldsa-native v2.1.0)
//   CB_SIG_MLDSA_LEVELS ML-DSA-44, -65 and -87 (MLDSA_Levels library, same code, all three levels)
//
// Fair-comparison rules (same as the drone study):
//   * sign and verify start from the 64-byte message; for ECDSA and RSA the SHA-256 of the
//     message is part of the timed operation (Ed25519 and ML-DSA hash inside).
//   * every run signs a different message (cb_make_message), the same messages for all algorithms
//   * one key is used for all signatures; key generation is timed separately with fresh keys
//   * keys sit in static memory, so the stack numbers show only the algorithm
#pragma once
#include "CryptoBench.h"
#include "cb_common.h"
#include "cb_sig_vectors.h"
#include "cb_kex_vectors.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/pk.h"
#include "mbedtls/rsa.h"

#ifndef CB_RSA_KEYGEN_RUNS
#define CB_RSA_KEYGEN_RUNS 30           // one RSA-3072 key takes 4-47 s
#endif

#define CB_MAX_SIG_BYTES 4627           // ML-DSA-87
static uint8_t cbs_msg[CB_MSG_SIZE];
static uint8_t cbs_sig[CB_MAX_SIG_BYTES];
static size_t cbs_siglen = 0;
static uint32_t cbs_sig_min = 0xFFFFFFFF, cbs_sig_max = 0;

static int cbs_prepare_msg(uint32_t i) {
  cb_make_message(i, cbs_msg);
  return 0;
}
static void cbs_note_len() {            // signature sizes, recorded outside the timed part
  if (cbs_siglen < cbs_sig_min) cbs_sig_min = cbs_siglen;
  if (cbs_siglen > cbs_sig_max) cbs_sig_max = cbs_siglen;
}
static void cbs_print_sizes(const char* name, size_t pk, size_t sk) {
  Serial.printf("SIZE,%s,pk=%u,sk=%u,sig_min=%u,sig_max=%u\n", name, (unsigned)pk, (unsigned)sk,
                (unsigned)cbs_sig_min, (unsigned)cbs_sig_max);
  cbs_sig_min = 0xFFFFFFFF;
  cbs_sig_max = 0;
}

// ============================================================================================
// Ed25519 (libsodium)
// ============================================================================================
#ifdef CB_SIG_ED25519
static uint8_t ed_pk[32], ed_sk[64], ed_tmp_pk[32], ed_tmp_sk[64];

static bool ed_kat() {                  // RFC 8032 section 7.1, test 1
  if (!cb_crypto_init()) return false;
  uint8_t pk[32], sk[64], sig[64];
  unsigned long long len = 0;
  const uint8_t empty = 0;
  if (crypto_sign_ed25519_seed_keypair(pk, sk, KAT_ED25519_SEED) != 0) return false;
  if (memcmp(pk, KAT_ED25519_PK, 32) != 0) return false;
  if (crypto_sign_ed25519_detached(sig, &len, &empty, 0, sk) != 0 || len != 64) return false;
  if (memcmp(sig, KAT_ED25519_SIG, 64) != 0) return false;
  if (crypto_sign_ed25519_verify_detached(sig, &empty, 0, pk) != 0) return false;
  sig[10] ^= 0x01;                      // one changed bit must be rejected
  return crypto_sign_ed25519_verify_detached(sig, &empty, 0, pk) != 0;
}
static int ed_keygen() { return crypto_sign_ed25519_keypair(ed_tmp_pk, ed_tmp_sk); }
static int ed_setup() { return crypto_sign_ed25519_keypair(ed_pk, ed_sk); }
static int ed_sign() {
  unsigned long long l = 0;
  int rc = crypto_sign_ed25519_detached(cbs_sig, &l, cbs_msg, CB_MSG_SIZE, ed_sk);
  cbs_siglen = (size_t)l;
  return rc;
}
static int ed_verify() { return crypto_sign_ed25519_verify_detached(cbs_sig, cbs_msg, CB_MSG_SIZE, ed_pk); }
static int ed_check() { cbs_note_len(); return 0; }
static void ed_sizes() { cbs_print_sizes("Ed25519", 32, 64); }
static void ed_teardown() { sodium_memzero(ed_sk, sizeof ed_sk); }

static const CbAlg CB_ED25519 = {
  "Ed25519", "sig", "libsodium (ESP-IDF component)", "~128-bit classical",
  ed_kat, ed_sizes, ed_teardown, 2,
  {{CB_RUNS, false, nullptr, nullptr, nullptr, 1, {{"keygen", ed_keygen}}},
   {CB_RUNS, false, ed_setup, cbs_prepare_msg, ed_check, 2, {{"sign", ed_sign}, {"verify", ed_verify}}}}};
#endif

// ============================================================================================
// ECDSA P-256 with SHA-256 (mbedTLS)
// ============================================================================================
#ifdef CB_SIG_ECDSA_P256
static mbedtls_ecdsa_context ec_key;
static bool ec_key_ready = false;

static bool ec_kat() {                  // RFC 6979 A.2.5, P-256, SHA-256, message "sample"
  if (!cb_crypto_init()) return false;
  bool ok = false;
  uint8_t x[32], ux[32], uy[32], q[65], h[32], sig[80];
  size_t qlen = 0, slen = 0;
  mbedtls_ecp_keypair kp;
  mbedtls_ecp_keypair_init(&kp);
  if (!cb_hex_to_bytes(KAT_ECDSA_X_HEX, x, 32) || !cb_hex_to_bytes(KAT_ECDSA_UX_HEX, ux, 32) ||
      !cb_hex_to_bytes(KAT_ECDSA_UY_HEX, uy, 32)) goto done;
  if (mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, &kp, x, 32) != 0) goto done;
  if (mbedtls_ecp_keypair_calc_public(&kp, mbedtls_ctr_drbg_random, &cb_drbg) != 0) goto done;
  if (mbedtls_ecp_write_public_key(&kp, MBEDTLS_ECP_PF_UNCOMPRESSED, &qlen, q, sizeof q) != 0) goto done;
  if (qlen != 65 || q[0] != 0x04 || memcmp(q + 1, ux, 32) != 0 || memcmp(q + 33, uy, 32) != 0) goto done;
  cb_sha256((const uint8_t*)KAT_ECDSA_MSG, strlen(KAT_ECDSA_MSG), h);
  if (mbedtls_ecdsa_write_signature(&kp, MBEDTLS_MD_SHA256, h, 32, sig, sizeof sig, &slen,
                                    mbedtls_ctr_drbg_random, &cb_drbg) != 0) goto done;
  if (slen != sizeof(KAT_ECDSA_SIG_DER) || memcmp(sig, KAT_ECDSA_SIG_DER, slen) != 0) goto done;
  if (mbedtls_ecdsa_read_signature(&kp, h, 32, sig, slen) != 0) goto done;
  sig[slen - 5] ^= 0x01;
  ok = mbedtls_ecdsa_read_signature(&kp, h, 32, sig, slen) != 0;
done:
  mbedtls_ecp_keypair_free(&kp);
  return ok;
}
static int ec_keygen() {
  mbedtls_ecdsa_context k;
  mbedtls_ecdsa_init(&k);
  int rc = mbedtls_ecdsa_genkey(&k, MBEDTLS_ECP_DP_SECP256R1, mbedtls_ctr_drbg_random, &cb_drbg);
  mbedtls_ecdsa_free(&k);
  return rc;
}
static int ec_setup() {
  mbedtls_ecdsa_init(&ec_key);
  ec_key_ready = true;
  return mbedtls_ecdsa_genkey(&ec_key, MBEDTLS_ECP_DP_SECP256R1, mbedtls_ctr_drbg_random, &cb_drbg);
}
static int ec_sign() {
  uint8_t h[32];
  cb_sha256(cbs_msg, CB_MSG_SIZE, h);
  return mbedtls_ecdsa_write_signature(&ec_key, MBEDTLS_MD_SHA256, h, 32, cbs_sig, sizeof cbs_sig, &cbs_siglen,
                                       mbedtls_ctr_drbg_random, &cb_drbg);
}
static int ec_verify() {
  uint8_t h[32];
  cb_sha256(cbs_msg, CB_MSG_SIZE, h);
  return mbedtls_ecdsa_read_signature(&ec_key, h, 32, cbs_sig, cbs_siglen);
}
static int ec_check() { cbs_note_len(); return 0; }
static void ec_sizes() { cbs_print_sizes("ECDSA-P256", 65, 32); }   // uncompressed point; private scalar
static void ec_teardown() {
  if (ec_key_ready) mbedtls_ecdsa_free(&ec_key);
  ec_key_ready = false;
}

static const CbAlg CB_ECDSA_P256 = {
  "ECDSA-P256", "sig", "mbedTLS (hardware MPI + SHA)", "~128-bit classical",
  ec_kat, ec_sizes, ec_teardown, 2,
  {{CB_RUNS, false, nullptr, nullptr, nullptr, 1, {{"keygen", ec_keygen}}},
   {CB_RUNS, false, ec_setup, cbs_prepare_msg, ec_check, 2, {{"sign", ec_sign}, {"verify", ec_verify}}}}};
#endif

// ============================================================================================
// RSA-3072, PKCS#1 v1.5 with SHA-256, e = 65537 (mbedTLS)
// ============================================================================================
#ifdef CB_SIG_RSA3072
static mbedtls_pk_context rsa_key;
static bool rsa_key_ready = false;

static bool rsa_kat() {                 // fixed test key; signature checked against OpenSSL
  if (!cb_crypto_init()) return false;
  bool ok = false;
  uint8_t h[32], d[32];
  static uint8_t sig[384];
  size_t slen = 0;
  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);
  if (mbedtls_pk_parse_key(&pk, (const unsigned char*)KAT_RSA_KEY_PEM, sizeof(KAT_RSA_KEY_PEM), NULL, 0,
                           mbedtls_ctr_drbg_random, &cb_drbg) != 0) goto done;
  cb_sha256((const uint8_t*)KAT_RSA_MSG, strlen(KAT_RSA_MSG), h);
  if (mbedtls_pk_sign(&pk, MBEDTLS_MD_SHA256, h, 32, sig, sizeof sig, &slen,
                      mbedtls_ctr_drbg_random, &cb_drbg) != 0 || slen != 384) goto done;
  cb_sha256(sig, slen, d);
  if (memcmp(d, KAT_RSA_SIG_SHA256, 32) != 0) goto done;
  if (mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, h, 32, sig, slen) != 0) goto done;
  sig[100] ^= 0x01;
  ok = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, h, 32, sig, slen) != 0;
done:
  mbedtls_pk_free(&pk);
  return ok;
}
static int rsa_keygen() {
  mbedtls_pk_context k;
  mbedtls_pk_init(&k);
  int rc = mbedtls_pk_setup(&k, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA));
  if (rc == 0) rc = mbedtls_rsa_gen_key(mbedtls_pk_rsa(k), mbedtls_ctr_drbg_random, &cb_drbg, 3072, 65537);
  mbedtls_pk_free(&k);
  return rc;
}
static int rsa_setup() {
  mbedtls_pk_init(&rsa_key);
  rsa_key_ready = true;
  int rc = mbedtls_pk_setup(&rsa_key, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA));
  if (rc == 0) rc = mbedtls_rsa_gen_key(mbedtls_pk_rsa(rsa_key), mbedtls_ctr_drbg_random, &cb_drbg, 3072, 65537);
  return rc;
}
static int rsa_sign() {
  uint8_t h[32];
  cb_sha256(cbs_msg, CB_MSG_SIZE, h);
  return mbedtls_pk_sign(&rsa_key, MBEDTLS_MD_SHA256, h, 32, cbs_sig, sizeof cbs_sig, &cbs_siglen,
                         mbedtls_ctr_drbg_random, &cb_drbg);
}
static int rsa_verify() {
  uint8_t h[32];
  cb_sha256(cbs_msg, CB_MSG_SIZE, h);
  return mbedtls_pk_verify(&rsa_key, MBEDTLS_MD_SHA256, h, 32, cbs_sig, cbs_siglen);
}
static int rsa_check() { cbs_note_len(); return 0; }
static void rsa_sizes() {               // public key on the wire: the 384-byte modulus (e fixed)
  static uint8_t der[2400];
  int n = rsa_key_ready ? mbedtls_pk_write_key_der(&rsa_key, der, sizeof der) : 0;
  cbs_print_sizes("RSA-3072", 384, n > 0 ? (size_t)n : 0);   // sk = PKCS#1 DER, measured
}
static void rsa_teardown() {
  if (rsa_key_ready) mbedtls_pk_free(&rsa_key);
  rsa_key_ready = false;
}

static const CbAlg CB_RSA3072 = {
  "RSA-3072", "sig", "mbedTLS (hardware MPI + SHA)", "~128-bit classical",
  rsa_kat, rsa_sizes, rsa_teardown, 2,
  {{CB_RSA_KEYGEN_RUNS, true, nullptr, nullptr, nullptr, 1, {{"keygen", rsa_keygen}}},
   {CB_RUNS, false, rsa_setup, cbs_prepare_msg, rsa_check, 2, {{"sign", rsa_sign}, {"verify", rsa_verify}}}}};
#endif

// ============================================================================================
// ML-DSA-44 (the PQC VPN's MLDSA44 library: pure ML-DSA, empty context, hedged signing)
// ============================================================================================
#ifdef CB_SIG_MLDSA44
#include <MLDSA44.h>
static uint8_t ml44_pk[MLDSA44::PUBLIC_KEY_SIZE], ml44_sk[MLDSA44::SECRET_KEY_SIZE];
static uint8_t ml44_tmp_pk[MLDSA44::PUBLIC_KEY_SIZE], ml44_tmp_sk[MLDSA44::SECRET_KEY_SIZE];

// Key pair from the seed 00..1f and the deterministic signature of 60..7f must match dilithium-py
// byte for byte (by SHA-256); then a hedged signature must verify, and a changed signature or a
// changed message must be rejected. The wrapper has no deterministic signing, so the KAT calls the
// library's own FIPS 204 Sign_internal directly (the same code the wrapper uses).
extern "C" int PQCP_MLDSA_NATIVE_MLDSA44_signature_internal(uint8_t* sig, const uint8_t* m, size_t mlen,
                                                           const uint8_t* pre, size_t prelen,
                                                           const uint8_t* rnd, const uint8_t* sk, int externalmu);
static bool ml44_kat() {
  if (!cb_crypto_init()) return false;
  uint8_t seed[32], d[32], msg[32], zero[32] = {0};
  const uint8_t pre[2] = {0, 0};          // FIPS 204 M' prefix for an empty context
  for (int i = 0; i < 32; i++) { seed[i] = i; msg[i] = 0x60 + i; }
  if (MLDSA44::generateKeypairFromSeed(ml44_tmp_pk, ml44_tmp_sk, seed) != 0) return false;
  cb_sha256(ml44_tmp_pk, MLDSA44::PUBLIC_KEY_SIZE, d);
  if (memcmp(d, KAT_MLDSA44_PK_SHA256, 32) != 0) return false;
  if (PQCP_MLDSA_NATIVE_MLDSA44_signature_internal(cbs_sig, msg, 32, pre, 2, zero, ml44_tmp_sk, 0) != 0) return false;
  cb_sha256(cbs_sig, MLDSA44::SIGNATURE_SIZE, d);
  if (memcmp(d, KAT_MLDSA44_SIG_SHA256, 32) != 0) return false;
  size_t slen = 0;
  if (MLDSA44::sign(cbs_sig, &slen, msg, 32, ml44_tmp_sk) != 0 || slen != MLDSA44::SIGNATURE_SIZE) return false;
  if (MLDSA44::verify(cbs_sig, slen, msg, 32, ml44_tmp_pk) != 0) return false;
  msg[0] ^= 0x01;
  if (MLDSA44::verify(cbs_sig, slen, msg, 32, ml44_tmp_pk) == 0) return false;
  msg[0] ^= 0x01;
  cbs_sig[7] ^= 0x01;
  return MLDSA44::verify(cbs_sig, slen, msg, 32, ml44_tmp_pk) != 0;
}
static int ml44_keygen() { return MLDSA44::generateKeypair(ml44_tmp_pk, ml44_tmp_sk); }
static int ml44_setup() { return MLDSA44::generateKeypair(ml44_pk, ml44_sk); }
static int ml44_sign() { return MLDSA44::sign(cbs_sig, &cbs_siglen, cbs_msg, CB_MSG_SIZE, ml44_sk); }
static int ml44_verify() { return MLDSA44::verify(cbs_sig, cbs_siglen, cbs_msg, CB_MSG_SIZE, ml44_pk); }
static int ml44_check() { cbs_note_len(); return 0; }
static void ml44_sizes() {
  cbs_print_sizes("ML-DSA-44", MLDSA44::PUBLIC_KEY_SIZE, MLDSA44::SECRET_KEY_SIZE);
}
static void ml44_teardown() { memset(ml44_sk, 0, sizeof ml44_sk); }

static const CbAlg CB_MLDSA44 = {
  "ML-DSA-44", "sig", "MLDSA44 (VPN library, mldsa-native v2.1.0)", "NIST category 2",
  ml44_kat, ml44_sizes, ml44_teardown, 2,
  {{CB_RUNS, false, nullptr, nullptr, nullptr, 1, {{"keygen", ml44_keygen}}},
   {CB_RUNS, false, ml44_setup, cbs_prepare_msg, ml44_check, 2, {{"sign", ml44_sign}, {"verify", ml44_verify}}}}};
#endif

// ============================================================================================
// ML-DSA-44 / 65 / 87 (MLDSA_Levels: the VPN's mldsa-native v2.1.0 code, all levels in one build)
// ============================================================================================
#ifdef CB_SIG_MLDSA_LEVELS
#include <MLDSA_Levels.h>
static uint8_t mll_pk[FYP_MLDSA87_PK_BYTES], mll_sk[FYP_MLDSA87_SK_BYTES];
static uint8_t mll_tmp_pk[FYP_MLDSA87_PK_BYTES], mll_tmp_sk[FYP_MLDSA87_SK_BYTES];

#define CB_MLDSA_LEVEL(L, CAT)                                                                        \
  static bool mll##L##_kat() {                                                                        \
    if (!cb_crypto_init()) return false;                                                              \
    uint8_t seed[32], d[32], msg[32], zero[32] = {0};                                                 \
    const uint8_t pre[2] = {0, 0};                                                                    \
    for (int i = 0; i < 32; i++) { seed[i] = i; msg[i] = 0x60 + i; }                                  \
    if (FYP_MLDSA##L##_keypair_internal(mll_tmp_pk, mll_tmp_sk, seed) != 0) return false;            \
    cb_sha256(mll_tmp_pk, FYP_MLDSA##L##_PK_BYTES, d);                                                \
    if (memcmp(d, KAT_MLDSA##L##_PK_SHA256, 32) != 0) return false;                                   \
    if (FYP_MLDSA##L##_signature_internal(cbs_sig, msg, 32, pre, 2, zero, mll_tmp_sk, 0) != 0) return false; \
    cb_sha256(cbs_sig, FYP_MLDSA##L##_SIG_BYTES, d);                                                  \
    if (memcmp(d, KAT_MLDSA##L##_SIG_SHA256, 32) != 0) return false;                                 \
    if (FYP_MLDSA##L##_verify(cbs_sig, msg, 32, NULL, 0, mll_tmp_pk) != 0) return false;              \
    cbs_sig[7] ^= 0x01;                                                                               \
    return FYP_MLDSA##L##_verify(cbs_sig, msg, 32, NULL, 0, mll_tmp_pk) != 0;                         \
  }                                                                                                   \
  static int mll##L##_keygen() { return FYP_MLDSA##L##_keypair(mll_tmp_pk, mll_tmp_sk); }             \
  static int mll##L##_setup() { return FYP_MLDSA##L##_keypair(mll_pk, mll_sk); }                      \
  static int mll##L##_sign() {                                                                        \
    cbs_siglen = FYP_MLDSA##L##_SIG_BYTES;                                                            \
    return FYP_MLDSA##L##_signature(cbs_sig, cbs_msg, CB_MSG_SIZE, NULL, 0, mll_sk);                  \
  }                                                                                                   \
  static int mll##L##_verify() { return FYP_MLDSA##L##_verify(cbs_sig, cbs_msg, CB_MSG_SIZE, NULL, 0, mll_pk); } \
  static int mll##L##_check() { cbs_note_len(); return 0; }                                           \
  static void mll##L##_sizes() {                                                                      \
    cbs_print_sizes("ML-DSA-" #L, FYP_MLDSA##L##_PK_BYTES, FYP_MLDSA##L##_SK_BYTES);                  \
  }                                                                                                   \
  static void mll##L##_teardown() { memset(mll_sk, 0, sizeof mll_sk); }                               \
  static const CbAlg CB_MLDSA##L##_LV = {                                                             \
    "ML-DSA-" #L, "sig", "MLDSA_Levels (mldsa-native v2.1.0, all levels in one build)", CAT,          \
    mll##L##_kat, mll##L##_sizes, mll##L##_teardown, 2,                                               \
    {{CB_RUNS, false, nullptr, nullptr, nullptr, 1, {{"keygen", mll##L##_keygen}}},                   \
     {CB_RUNS, false, mll##L##_setup, cbs_prepare_msg, mll##L##_check, 2,                             \
      {{"sign", mll##L##_sign}, {"verify", mll##L##_verify}}}}};
CB_MLDSA_LEVEL(44, "NIST category 2")
CB_MLDSA_LEVEL(65, "NIST category 3")
CB_MLDSA_LEVEL(87, "NIST category 5")
#endif
