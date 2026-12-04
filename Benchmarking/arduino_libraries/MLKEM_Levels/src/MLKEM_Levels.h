/*
 * MLKEM_Levels.h - the public functions of the three ML-KEM builds in this library
 * (mlkem512_unit.c, mlkem768_unit.c, mlkem1024_unit.c). Usable from C and C++.
 *
 * All functions return 0 on success. ML-KEM (FIPS 203), as in mlkem-native v2.1.0:
 *   keypair_derand : ML-KEM.KeyGen_internal (Alg. 16), key pair from 64 bytes d || z
 *   keypair        : ML-KEM.KeyGen (Alg. 19), d and z from the ESP32 hardware random generator
 *   enc_derand     : ML-KEM.Encaps_internal (Alg. 17) with a fixed 32-byte m (known-answer test only)
 *   enc            : ML-KEM.Encaps (Alg. 20), includes the encapsulation-key check
 *   dec            : ML-KEM.Decaps (Alg. 21), implicit rejection of a changed ciphertext
 * The ML-KEM-512 build is the same code and settings as the VPN's MLKEM512 library.
 */
#ifndef FYP_MLKEM_LEVELS_H
#define FYP_MLKEM_LEVELS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Sizes in bytes (FIPS 203, Table 3) */
#define FYP_MLKEM512_EK_BYTES 800
#define FYP_MLKEM512_DK_BYTES 1632
#define FYP_MLKEM512_CT_BYTES 768
#define FYP_MLKEM768_EK_BYTES 1184
#define FYP_MLKEM768_DK_BYTES 2400
#define FYP_MLKEM768_CT_BYTES 1088
#define FYP_MLKEM1024_EK_BYTES 1568
#define FYP_MLKEM1024_DK_BYTES 3168
#define FYP_MLKEM1024_CT_BYTES 1568
#define FYP_MLKEM_SS_BYTES 32

#define FYP_MLKEM_DECLARE(L)                                                                   \
  int FYP_MLKEM##L##_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t coins[64]);        \
  int FYP_MLKEM##L##_keypair(uint8_t *pk, uint8_t *sk);                                        \
  int FYP_MLKEM##L##_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t coins[32]); \
  int FYP_MLKEM##L##_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);                          \
  int FYP_MLKEM##L##_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

FYP_MLKEM_DECLARE(512)
FYP_MLKEM_DECLARE(768)
FYP_MLKEM_DECLARE(1024)

#ifdef __cplusplus
}
#endif

#endif /* FYP_MLKEM_LEVELS_H */
