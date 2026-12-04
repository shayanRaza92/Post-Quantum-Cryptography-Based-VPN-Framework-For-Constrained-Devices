#include "MLDSA44.h"

extern "C" {
#include "mldsa_native/mldsa_native.h"
}

static_assert(MLDSA44::PUBLIC_KEY_SIZE == MLDSA44_PUBLICKEYBYTES, "pk size mismatch");
static_assert(MLDSA44::SECRET_KEY_SIZE == MLDSA44_SECRETKEYBYTES, "sk size mismatch");
static_assert(MLDSA44::SIGNATURE_SIZE  == MLDSA44_BYTES,          "sig size mismatch");
static_assert(MLDSA44::SEED_SIZE       == MLDSA_SEEDBYTES,        "seed size mismatch");

int MLDSA44::generateKeypair(uint8_t* pk, uint8_t* sk) {
  return PQCP_MLDSA_NATIVE_MLDSA44_keypair(pk, sk);
}

int MLDSA44::generateKeypairFromSeed(uint8_t* pk, uint8_t* sk, const uint8_t* seed) {
  return PQCP_MLDSA_NATIVE_MLDSA44_keypair_internal(pk, sk, seed);
}

// mldsa-native v2 always writes a signature of exactly SIGNATURE_SIZE bytes, so the
// wrapper reports that length (the VPN code keeps its siglen argument).
int MLDSA44::sign(uint8_t* sig, size_t* siglen, const uint8_t* msg, size_t msglen, const uint8_t* sk) {
  int rc = PQCP_MLDSA_NATIVE_MLDSA44_signature(sig, msg, msglen, nullptr, 0, sk);
  if (siglen) *siglen = rc == 0 ? SIGNATURE_SIZE : 0;
  return rc;
}

// A signature of any other length is refused before the library is called.
int MLDSA44::verify(const uint8_t* sig, size_t siglen, const uint8_t* msg, size_t msglen, const uint8_t* pk) {
  if (siglen != SIGNATURE_SIZE) return -1;
  return PQCP_MLDSA_NATIVE_MLDSA44_verify(sig, msg, msglen, nullptr, 0, pk);
}
