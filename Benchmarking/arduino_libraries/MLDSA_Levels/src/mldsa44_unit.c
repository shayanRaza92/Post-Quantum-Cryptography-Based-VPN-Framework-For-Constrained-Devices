/*
 * Builds the unmodified mldsa-native v2.1.0 sources (../mldsa_native/) as level 44,
 * using the library's own multi-level build option.
 * This unit also builds the code shared by all levels (Keccak/SHAKE, constant-time helpers).
 * Public functions are named FYP_MLDSA44_<function>.
 */
#define MLD_CONFIG_PARAMETER_SET 44
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_NAMESPACE_PREFIX FYP_MLDSA

#include "../mldsa_native/ct.c"
#include "../mldsa_native/debug.c"
#include "../mldsa_native/packing.c"
#include "../mldsa_native/poly.c"
#include "../mldsa_native/poly_kl.c"
#include "../mldsa_native/polyvec.c"
#include "../mldsa_native/polyvec_lazy.c"
#include "../mldsa_native/sign.c"
#include "../mldsa_native/fips202/fips202.c"
#include "../mldsa_native/fips202/fips202x4.c"
#include "../mldsa_native/fips202/keccakf1600.c"
