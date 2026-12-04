/*
 * Builds the unmodified mlkem-native v2.1.0 sources (../mlkem_native/) as level 512,
 * using the library's own multi-level build option.
 * This unit also builds the code shared by all levels (Keccak/SHAKE, constant-time helpers).
 * Public functions are named FYP_MLKEM512_<function>.
 */
#define MLK_CONFIG_PARAMETER_SET 512
#define MLK_CONFIG_MULTILEVEL_BUILD
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_NAMESPACE_PREFIX FYP_MLKEM

#include "../mlkem_native/compress.c"
#include "../mlkem_native/debug.c"
#include "../mlkem_native/indcpa.c"
#include "../mlkem_native/kem.c"
#include "../mlkem_native/poly.c"
#include "../mlkem_native/poly_k.c"
#include "../mlkem_native/sampling.c"
#include "../mlkem_native/verify.c"
#include "../mlkem_native/fips202/fips202.c"
#include "../mlkem_native/fips202/fips202x4.c"
#include "../mlkem_native/fips202/keccakf1600.c"
