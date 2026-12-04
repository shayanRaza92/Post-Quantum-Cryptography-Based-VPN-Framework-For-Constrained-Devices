/*
 * Builds the unmodified mldsa-native v2.1.0 sources (../mldsa_native/) as level 87,
 * using the library's own multi-level build option.
 * Shared code (Keccak/SHAKE, constant-time helpers) comes from the 44 unit.
 * Public functions are named FYP_MLDSA87_<function>.
 */
#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_MULTILEVEL_NO_SHARED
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
