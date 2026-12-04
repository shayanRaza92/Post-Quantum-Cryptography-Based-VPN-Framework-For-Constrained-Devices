// cb_kex_algs.h - the key-exchange algorithms, each described for the CryptoBench harness.
//
// Turn an algorithm on by defining its macro BEFORE including this file:
//   CB_KEX_X25519         X25519 (libsodium crypto_scalarmult, as in the classical VPN client)
//   CB_KEX_ECDH_P256      ECDH on P-256 (mbedTLS)
//   CB_KEX_DH3072         finite-field DH, RFC 7919 ffdhe3072, g = 2 (mbedTLS bignum)
//   CB_KEX_MLKEM512_VPN   ML-KEM-512 from the PQC VPN's own MLKEM512 library
//   CB_KEX_MLKEM_LEVELS   ML-KEM-512, -768 and -1024 from the MLKEM_Levels library
//
// Every algorithm is timed as the same three steps, with a fresh key pair in every run:
//   keygen   initiator makes its key pair               (ESP32 in the VPN)
//   respond  the other side answers:                    (gateway in the VPN)
//              Diffie-Hellman types: its own key pair + the shared secret
//              ML-KEM: encapsulation against the initiator's key
//   finish   initiator gets the shared secret:          (ESP32 in the VPN)
//              Diffie-Hellman types: shared secret from the answer
//              ML-KEM: decapsulation of the ciphertext
// After every run (untimed) both sides must hold the same secret, otherwise the run counts as wrong.
// ESP32 cost of one handshake = keygen + finish. The raw shared secret is measured; the key
// derivation (HKDF) that follows is the same for every algorithm and is not part of this test.
#pragma once
#include "CryptoBench.h"
#include "cb_common.h"
#include "cb_kex_vectors.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/bignum.h"

static uint8_t cbk_ka[384], cbk_kb[384];        // shared secret: initiator side, responder side
static size_t cbk_klen = 32;

static int cbk_check() { return memcmp(cbk_ka, cbk_kb, cbk_klen) == 0 ? 0 : -1; }

static void cbk_print_sizes(const char* name, size_t init_msg, size_t resp_msg, size_t kept, size_t shared) {
  Serial.printf("SIZE,%s,initiator_sends=%u,responder_sends=%u,initiator_secret_key=%u,shared_secret=%u\n",
                name, (unsigned)init_msg, (unsigned)resp_msg, (unsigned)kept, (unsigned)shared);
}

// ============================================================================================
// X25519 (libsodium)
// ============================================================================================
#ifdef CB_KEX_X25519
static uint8_t x_a_sk[32], x_a_pk[32], x_b_sk[32], x_b_pk[32];

static bool x_kat() {                   // RFC 7748 section 6.1
  if (!cb_crypto_init()) return false;
  static const uint8_t a[32] = {0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,
                                0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a};
  static const uint8_t A[32] = {0x85,0x20,0xf0,0x09,0x89,0x30,0xa7,0x54,0x74,0x8b,0x7d,0xdc,0xb4,0x3e,0xf7,0x5a,
                                0x0d,0xbf,0x3a,0x0d,0x26,0x38,0x1a,0xf4,0xeb,0xa4,0xa9,0x8e,0xaa,0x9b,0x4e,0x6a};
  static const uint8_t b[32] = {0x5d,0xab,0x08,0x7e,0x62,0x4a,0x8a,0x4b,0x79,0xe1,0x7f,0x8b,0x83,0x80,0x0e,0xe6,
                                0x6f,0x3b,0xb1,0x29,0x26,0x18,0xb6,0xfd,0x1c,0x2f,0x8b,0x27,0xff,0x88,0xe0,0xeb};
  static const uint8_t B[32] = {0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,0xd3,0x5b,0x61,0xc2,0xec,0xe4,0x35,0x37,
                                0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f};
  static const uint8_t K[32] = {0x4a,0x5d,0x9d,0x5b,0xa4,0xce,0x2d,0xe1,0x72,0x8e,0x3b,0xf4,0x80,0x35,0x0f,0x25,
                                0xe0,0x7e,0x21,0xc9,0x47,0xd1,0x9e,0x33,0x76,0xf0,0x9b,0x3c,0x1e,0x16,0x17,0x42};
  uint8_t out[32], zero[32] = {0};
  if (crypto_scalarmult_base(out, a) != 0 || memcmp(out, A, 32) != 0) return false;
  if (crypto_scalarmult_base(out, b) != 0 || memcmp(out, B, 32) != 0) return false;
  if (crypto_scalarmult(out, a, B) != 0 || memcmp(out, K, 32) != 0) return false;
  if (crypto_scalarmult(out, b, A) != 0 || memcmp(out, K, 32) != 0) return false;
  return crypto_scalarmult(out, a, zero) != 0;   // a bad (low-order) public key must be refused
}
static int x_keygen() {
  randombytes_buf(x_a_sk, 32);
  return crypto_scalarmult_base(x_a_pk, x_a_sk);
}
static int x_respond() {
  randombytes_buf(x_b_sk, 32);
  int rc = crypto_scalarmult_base(x_b_pk, x_b_sk);
  if (rc == 0) rc = crypto_scalarmult(cbk_kb, x_b_sk, x_a_pk);
  return rc;
}
static int x_finish() { return crypto_scalarmult(cbk_ka, x_a_sk, x_b_pk); }
static int x_setup() { cbk_klen = 32; return 0; }
static void x_sizes() { cbk_print_sizes("X25519", 32, 32, 32, 32); }
static void x_teardown() { sodium_memzero(x_a_sk, 32); sodium_memzero(x_b_sk, 32); }

static const CbAlg CB_X25519 = {
  "X25519", "kex", "libsodium (ESP-IDF component)", "~128-bit classical",
  x_kat, x_sizes, x_teardown, 1,
  {{CB_RUNS, false, x_setup, nullptr, cbk_check, 3, {{"keygen", x_keygen}, {"respond", x_respond}, {"finish", x_finish}}}}};
#endif

// ============================================================================================
// ECDH P-256 (mbedTLS). Public values are uncompressed points (65 bytes); the shared secret
// is the x-coordinate (32 bytes). The received point is checked to be on the curve.
// ============================================================================================
#ifdef CB_KEX_ECDH_P256
static mbedtls_ecp_group ecdh_grp;
static mbedtls_mpi ecdh_a, ecdh_b;
static uint8_t ecdh_a_pub[65], ecdh_b_pub[65];
static bool ecdh_ready = false;

static int ecdh_init() {
  if (ecdh_ready) return 0;
  mbedtls_ecp_group_init(&ecdh_grp);
  mbedtls_mpi_init(&ecdh_a);
  mbedtls_mpi_init(&ecdh_b);
  ecdh_ready = true;
  return mbedtls_ecp_group_load(&ecdh_grp, MBEDTLS_ECP_DP_SECP256R1);
}
static int ecdh_pub_of(const mbedtls_mpi* d, uint8_t* out) {    // KAT only: Q = d * G
  mbedtls_ecp_point Q;
  mbedtls_ecp_point_init(&Q);
  size_t olen = 0;
  int rc = mbedtls_ecp_mul(&ecdh_grp, &Q, d, &ecdh_grp.G, mbedtls_ctr_drbg_random, &cb_drbg);
  if (rc == 0) rc = mbedtls_ecp_point_write_binary(&ecdh_grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, out, 65);
  mbedtls_ecp_point_free(&Q);
  return rc == 0 && olen == 65 ? 0 : -1;
}
static int ecdh_keygen_into(mbedtls_mpi* d, uint8_t* out) {
  mbedtls_ecp_point Q;
  mbedtls_ecp_point_init(&Q);
  size_t olen = 0;
  int rc = mbedtls_ecdh_gen_public(&ecdh_grp, d, &Q, mbedtls_ctr_drbg_random, &cb_drbg);
  if (rc == 0) rc = mbedtls_ecp_point_write_binary(&ecdh_grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, out, 65);
  if (rc == 0 && olen != 65) rc = -1;
  mbedtls_ecp_point_free(&Q);
  return rc;
}
static int ecdh_derive(const mbedtls_mpi* d, const uint8_t* peer, uint8_t* out) {
  mbedtls_ecp_point P;
  mbedtls_mpi z;
  mbedtls_ecp_point_init(&P);
  mbedtls_mpi_init(&z);
  int rc = mbedtls_ecp_point_read_binary(&ecdh_grp, &P, peer, 65);
  if (rc == 0) rc = mbedtls_ecp_check_pubkey(&ecdh_grp, &P);
  if (rc == 0) rc = mbedtls_ecdh_compute_shared(&ecdh_grp, &z, &P, d, mbedtls_ctr_drbg_random, &cb_drbg);
  if (rc == 0) rc = mbedtls_mpi_write_binary(&z, out, 32);
  mbedtls_mpi_free(&z);
  mbedtls_ecp_point_free(&P);
  return rc;
}
static bool ecdh_kat() {                // values from Python cryptography (OpenSSL)
  if (!cb_crypto_init() || ecdh_init() != 0) return false;
  uint8_t pub[65], k[32], bad[65];
  if (mbedtls_mpi_read_binary(&ecdh_a, KAT_P256_A_PRIV, 32) != 0) return false;
  if (mbedtls_mpi_read_binary(&ecdh_b, KAT_P256_B_PRIV, 32) != 0) return false;
  if (ecdh_pub_of(&ecdh_a, pub) != 0 || memcmp(pub, KAT_P256_A_PUB, 65) != 0) return false;
  if (ecdh_pub_of(&ecdh_b, pub) != 0 || memcmp(pub, KAT_P256_B_PUB, 65) != 0) return false;
  if (ecdh_derive(&ecdh_a, KAT_P256_B_PUB, k) != 0 || memcmp(k, KAT_P256_SHARED, 32) != 0) return false;
  if (ecdh_derive(&ecdh_b, KAT_P256_A_PUB, k) != 0 || memcmp(k, KAT_P256_SHARED, 32) != 0) return false;
  memcpy(bad, KAT_P256_B_PUB, 65);
  bad[64] ^= 0x01;                      // no longer on the curve: must be refused
  return ecdh_derive(&ecdh_a, bad, k) != 0;
}
static int ecdh_keygen() { return ecdh_keygen_into(&ecdh_a, ecdh_a_pub); }
static int ecdh_respond() {
  int rc = ecdh_keygen_into(&ecdh_b, ecdh_b_pub);
  if (rc == 0) rc = ecdh_derive(&ecdh_b, ecdh_a_pub, cbk_kb);
  return rc;
}
static int ecdh_finish() { return ecdh_derive(&ecdh_a, ecdh_b_pub, cbk_ka); }
static int ecdh_setup() { cbk_klen = 32; return ecdh_init(); }
static void ecdh_sizes() { cbk_print_sizes("ECDH-P256", 65, 65, 32, 32); }
static void ecdh_teardown() {
  if (!ecdh_ready) return;
  mbedtls_mpi_free(&ecdh_a);
  mbedtls_mpi_free(&ecdh_b);
  mbedtls_ecp_group_free(&ecdh_grp);
  ecdh_ready = false;
}

static const CbAlg CB_ECDH_P256 = {
  "ECDH-P256", "kex", "mbedTLS (hardware MPI)", "~128-bit classical",
  ecdh_kat, ecdh_sizes, ecdh_teardown, 1,
  {{CB_RUNS, false, ecdh_setup, nullptr, cbk_check, 3,
    {{"keygen", ecdh_keygen}, {"respond", ecdh_respond}, {"finish", ecdh_finish}}}}};
#endif

// ============================================================================================
// DH-3072, RFC 7919 ffdhe3072, g = 2 (mbedTLS bignum, hardware RSA accelerator)
// Private exponent x is random in [2, q), q = (p-1)/2 (same as the earlier classical VPN test).
// A received value Y must satisfy 2 <= Y <= p-2.
// ============================================================================================
#ifdef CB_KEX_DH3072
static const uint8_t FFDHE3072_P[384] = {
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xAD,0xF8,0x54,0x58,0xA2,0xBB,0x4A,0x9A,
  0xAF,0xDC,0x56,0x20,0x27,0x3D,0x3C,0xF1,0xD8,0xB9,0xC5,0x83,0xCE,0x2D,0x36,0x95,
  0xA9,0xE1,0x36,0x41,0x14,0x64,0x33,0xFB,0xCC,0x93,0x9D,0xCE,0x24,0x9B,0x3E,0xF9,
  0x7D,0x2F,0xE3,0x63,0x63,0x0C,0x75,0xD8,0xF6,0x81,0xB2,0x02,0xAE,0xC4,0x61,0x7A,
  0xD3,0xDF,0x1E,0xD5,0xD5,0xFD,0x65,0x61,0x24,0x33,0xF5,0x1F,0x5F,0x06,0x6E,0xD0,
  0x85,0x63,0x65,0x55,0x3D,0xED,0x1A,0xF3,0xB5,0x57,0x13,0x5E,0x7F,0x57,0xC9,0x35,
  0x98,0x4F,0x0C,0x70,0xE0,0xE6,0x8B,0x77,0xE2,0xA6,0x89,0xDA,0xF3,0xEF,0xE8,0x72,
  0x1D,0xF1,0x58,0xA1,0x36,0xAD,0xE7,0x35,0x30,0xAC,0xCA,0x4F,0x48,0x3A,0x79,0x7A,
  0xBC,0x0A,0xB1,0x82,0xB3,0x24,0xFB,0x61,0xD1,0x08,0xA9,0x4B,0xB2,0xC8,0xE3,0xFB,
  0xB9,0x6A,0xDA,0xB7,0x60,0xD7,0xF4,0x68,0x1D,0x4F,0x42,0xA3,0xDE,0x39,0x4D,0xF4,
  0xAE,0x56,0xED,0xE7,0x63,0x72,0xBB,0x19,0x0B,0x07,0xA7,0xC8,0xEE,0x0A,0x6D,0x70,
  0x9E,0x02,0xFC,0xE1,0xCD,0xF7,0xE2,0xEC,0xC0,0x34,0x04,0xCD,0x28,0x34,0x2F,0x61,
  0x91,0x72,0xFE,0x9C,0xE9,0x85,0x83,0xFF,0x8E,0x4F,0x12,0x32,0xEE,0xF2,0x81,0x83,
  0xC3,0xFE,0x3B,0x1B,0x4C,0x6F,0xAD,0x73,0x3B,0xB5,0xFC,0xBC,0x2E,0xC2,0x20,0x05,
  0xC5,0x8E,0xF1,0x83,0x7D,0x16,0x83,0xB2,0xC6,0xF3,0x4A,0x26,0xC1,0xB2,0xEF,0xFA,
  0x88,0x6B,0x42,0x38,0x61,0x1F,0xCF,0xDC,0xDE,0x35,0x5B,0x3B,0x65,0x19,0x03,0x5B,
  0xBC,0x34,0xF4,0xDE,0xF9,0x9C,0x02,0x38,0x61,0xB4,0x6F,0xC9,0xD6,0xE6,0xC9,0x07,
  0x7A,0xD9,0x1D,0x26,0x91,0xF7,0xF7,0xEE,0x59,0x8C,0xB0,0xFA,0xC1,0x86,0xD9,0x1C,
  0xAE,0xFE,0x13,0x09,0x85,0x13,0x92,0x70,0xB4,0x13,0x0C,0x93,0xBC,0x43,0x79,0x44,
  0xF4,0xFD,0x44,0x52,0xE2,0xD7,0x4D,0xD3,0x64,0xF2,0xE2,0x1E,0x71,0xF5,0x4B,0xFF,
  0x5C,0xAE,0x82,0xAB,0x9C,0x9D,0xF6,0x9E,0xE8,0x6D,0x2B,0xC5,0x22,0x36,0x3A,0x0D,
  0xAB,0xC5,0x21,0x97,0x9B,0x0D,0xEA,0xDA,0x1D,0xBF,0x9A,0x42,0xD5,0xC4,0x48,0x4E,
  0x0A,0xBC,0xD0,0x6B,0xFA,0x53,0xDD,0xEF,0x3C,0x1B,0x20,0xEE,0x3F,0xD5,0x9D,0x7C,
  0x25,0xE4,0x1D,0x2B,0x66,0xC6,0x2E,0x37,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
};
static mbedtls_mpi dh_P, dh_G, dh_Q, dh_Pm2, dh_RR, dh_xa, dh_xb;
static uint8_t dh_a_pub[384], dh_b_pub[384];
static bool dh_ready = false;

static int dh_init() {
  if (dh_ready) return 0;
  mbedtls_mpi* all[] = {&dh_P, &dh_G, &dh_Q, &dh_Pm2, &dh_RR, &dh_xa, &dh_xb};
  for (mbedtls_mpi* m : all) mbedtls_mpi_init(m);
  dh_ready = true;
  int rc = mbedtls_mpi_read_binary(&dh_P, FFDHE3072_P, sizeof FFDHE3072_P);
  if (rc == 0) rc = mbedtls_mpi_lset(&dh_G, 2);
  if (rc == 0) rc = mbedtls_mpi_sub_int(&dh_Q, &dh_P, 1);
  if (rc == 0) rc = mbedtls_mpi_shift_r(&dh_Q, 1);
  if (rc == 0) rc = mbedtls_mpi_sub_int(&dh_Pm2, &dh_P, 2);
  return rc;
}
static int dh_pub_of(const mbedtls_mpi* x, uint8_t* out) {
  mbedtls_mpi Y;
  mbedtls_mpi_init(&Y);
  int rc = mbedtls_mpi_exp_mod(&Y, &dh_G, x, &dh_P, &dh_RR);
  if (rc == 0) rc = mbedtls_mpi_write_binary(&Y, out, 384);
  mbedtls_mpi_free(&Y);
  return rc;
}
static int dh_keygen_into(mbedtls_mpi* x, uint8_t* out) {
  int rc = mbedtls_mpi_random(x, 2, &dh_Q, mbedtls_ctr_drbg_random, &cb_drbg);
  if (rc == 0) rc = dh_pub_of(x, out);
  return rc;
}
static int dh_derive(const mbedtls_mpi* x, const uint8_t* peer, uint8_t* out) {
  mbedtls_mpi Y, K;
  mbedtls_mpi_init(&Y);
  mbedtls_mpi_init(&K);
  int rc = mbedtls_mpi_read_binary(&Y, peer, 384);
  if (rc == 0 && (mbedtls_mpi_cmp_int(&Y, 2) < 0 || mbedtls_mpi_cmp_mpi(&Y, &dh_Pm2) > 0)) rc = -1;
  if (rc == 0) rc = mbedtls_mpi_exp_mod(&K, &Y, x, &dh_P, &dh_RR);
  if (rc == 0) rc = mbedtls_mpi_write_binary(&K, out, 384);
  mbedtls_mpi_free(&K);
  mbedtls_mpi_free(&Y);
  return rc;
}
static bool dh_kat() {                  // values from Python pow()
  if (!cb_crypto_init() || dh_init() != 0) return false;
  uint8_t d[32];
  static uint8_t pub_a[384], pub_b[384], one[384];
  if (mbedtls_mpi_read_binary(&dh_xa, KAT_DH_A_PRIV, 384) != 0) return false;
  if (mbedtls_mpi_read_binary(&dh_xb, KAT_DH_B_PRIV, 384) != 0) return false;
  if (dh_pub_of(&dh_xa, pub_a) != 0) return false;
  cb_sha256(pub_a, 384, d);
  if (memcmp(d, KAT_DH_A_PUB_SHA256, 32) != 0) return false;
  if (dh_pub_of(&dh_xb, pub_b) != 0) return false;
  cb_sha256(pub_b, 384, d);
  if (memcmp(d, KAT_DH_B_PUB_SHA256, 32) != 0) return false;
  if (dh_derive(&dh_xa, pub_b, cbk_ka) != 0) return false;
  cb_sha256(cbk_ka, 384, d);
  if (memcmp(d, KAT_DH_SHARED_SHA256, 32) != 0) return false;
  if (dh_derive(&dh_xb, pub_a, cbk_kb) != 0 || memcmp(cbk_ka, cbk_kb, 384) != 0) return false;
  memset(one, 0, 384);
  one[383] = 1;                         // Y = 1 is a bad public value: must be refused
  return dh_derive(&dh_xa, one, cbk_ka) != 0;
}
static int dh_keygen() { return dh_keygen_into(&dh_xa, dh_a_pub); }
static int dh_respond() {
  int rc = dh_keygen_into(&dh_xb, dh_b_pub);
  if (rc == 0) rc = dh_derive(&dh_xb, dh_a_pub, cbk_kb);
  return rc;
}
static int dh_finish() { return dh_derive(&dh_xa, dh_b_pub, cbk_ka); }
static int dh_setup() { cbk_klen = 384; return dh_init(); }
static void dh_sizes() { cbk_print_sizes("DH-3072", 384, 384, 384, 384); }
static void dh_teardown() {
  if (!dh_ready) return;
  mbedtls_mpi* all[] = {&dh_P, &dh_G, &dh_Q, &dh_Pm2, &dh_RR, &dh_xa, &dh_xb};
  for (mbedtls_mpi* m : all) mbedtls_mpi_free(m);
  dh_ready = false;
}

static const CbAlg CB_DH3072 = {
  "DH-3072", "kex", "mbedTLS bignum (hardware RSA accelerator)", "~128-bit classical",
  dh_kat, dh_sizes, dh_teardown, 1,
  {{CB_RUNS, false, dh_setup, nullptr, cbk_check, 3, {{"keygen", dh_keygen}, {"respond", dh_respond}, {"finish", dh_finish}}}}};
#endif

// ============================================================================================
// ML-KEM (FIPS 203). One adapter, used for the VPN library and for the three-level library.
// KAT: key pair from d || z and encapsulation with m must give exactly the kyber-py bytes
// (ek, dk, ct by SHA-256; the shared key in full); decapsulation must give the same key; a
// ciphertext with one changed bit must give the implicit-rejection key from kyber-py.
// ============================================================================================
#if defined(CB_KEX_MLKEM512_VPN) || defined(CB_KEX_MLKEM_LEVELS)
#define CBK_MAX_EK 1568
#define CBK_MAX_DK 3168
#define CBK_MAX_CT 1568
static uint8_t mk_ek[CBK_MAX_EK], mk_dk[CBK_MAX_DK], mk_ct[CBK_MAX_CT];

#define CB_MLKEM_ADAPTER(ID, NAME, LIB, CAT, EKB, DKB, CTB, KP, KPD, ENC, ENCD, DEC, KAT)                    \
  static bool ID##_kat() {                                                                                 \
    if (!cb_crypto_init()) return false;                                                                   \
    uint8_t coins[64], d[32], ss[32];                                                                      \
    memcpy(coins, KAT_MLKEM_D, 32);                                                                        \
    memcpy(coins + 32, KAT_MLKEM_Z, 32);                                                                   \
    if (KPD(mk_ek, mk_dk, coins) != 0) return false;                                                       \
    cb_sha256(mk_ek, EKB, d);                                                                              \
    if (memcmp(d, KAT##_EK_SHA256, 32) != 0) return false;                                                 \
    cb_sha256(mk_dk, DKB, d);                                                                              \
    if (memcmp(d, KAT##_DK_SHA256, 32) != 0) return false;                                                 \
    if (ENCD(mk_ct, cbk_kb, mk_ek, KAT_MLKEM_M) != 0) return false;                                        \
    cb_sha256(mk_ct, CTB, d);                                                                              \
    if (memcmp(d, KAT##_CT_SHA256, 32) != 0 || memcmp(cbk_kb, KAT##_SS, 32) != 0) return false;            \
    if (DEC(ss, mk_ct, mk_dk) != 0 || memcmp(ss, KAT##_SS, 32) != 0) return false;                        \
    mk_ct[0] ^= 0x01;                                                                                      \
    if (DEC(ss, mk_ct, mk_dk) != 0) return false;                                                          \
    return memcmp(ss, KAT##_SS_BAD, 32) == 0 && memcmp(ss, KAT##_SS, 32) != 0;                             \
  }                                                                                                        \
  static int ID##_keygen() { return KP(mk_ek, mk_dk); }                                                    \
  static int ID##_respond() { return ENC(mk_ct, cbk_kb, mk_ek); }                                          \
  static int ID##_finish() { return DEC(cbk_ka, mk_ct, mk_dk); }                                           \
  static int ID##_setup() { cbk_klen = 32; return 0; }                                                     \
  static void ID##_sizes() { cbk_print_sizes(NAME, EKB, CTB, DKB, 32); }                                   \
  static void ID##_teardown() { memset(mk_dk, 0, sizeof mk_dk); }                                          \
  static const CbAlg CB_##ID = {                                                                           \
    NAME, "kex", LIB, CAT, ID##_kat, ID##_sizes, ID##_teardown, 1,                                         \
    {{CB_RUNS, false, ID##_setup, nullptr, cbk_check, 3,                                                   \
      {{"keygen", ID##_keygen}, {"respond", ID##_respond}, {"finish", ID##_finish}}}}};
#endif

#ifdef CB_KEX_MLKEM512_VPN
#include <MLKEM512.h>
// The VPN wrapper has no deterministic encapsulation, so the KAT calls the library's own
// FIPS 203 Encaps_internal directly (same code the wrapper uses).
extern "C" int PQCP_MLKEM_NATIVE_MLKEM512_enc_derand(uint8_t* ct, uint8_t* ss, const uint8_t* pk,
                                                     const uint8_t* coins);
CB_MLKEM_ADAPTER(MLKEM512_VPN, "ML-KEM-512", "MLKEM512 (VPN library, mlkem-native v2.1.0)", "NIST category 1",
                 MLKEM512::PUBLIC_KEY_SIZE, MLKEM512::SECRET_KEY_SIZE, MLKEM512::CIPHERTEXT_SIZE,
                 MLKEM512::generateKeypair, MLKEM512::generateKeypairFromSeed, MLKEM512::encapsulate,
                 PQCP_MLKEM_NATIVE_MLKEM512_enc_derand, MLKEM512::decapsulate, KAT_MLKEM512)
#endif

#ifdef CB_KEX_MLKEM_LEVELS
#include <MLKEM_Levels.h>
#define CB_MLKEM_LEVEL(L, CAT)                                                                             \
  CB_MLKEM_ADAPTER(MLKEM##L, "ML-KEM-" #L, "MLKEM_Levels (mlkem-native v2.1.0, all levels in one build)", CAT, \
                   FYP_MLKEM##L##_EK_BYTES, FYP_MLKEM##L##_DK_BYTES, FYP_MLKEM##L##_CT_BYTES,              \
                   FYP_MLKEM##L##_keypair, FYP_MLKEM##L##_keypair_derand, FYP_MLKEM##L##_enc,              \
                   FYP_MLKEM##L##_enc_derand, FYP_MLKEM##L##_dec, KAT_MLKEM##L)
CB_MLKEM_LEVEL(512, "NIST category 1")
CB_MLKEM_LEVEL(768, "NIST category 3")
CB_MLKEM_LEVEL(1024, "NIST category 5")
#endif
