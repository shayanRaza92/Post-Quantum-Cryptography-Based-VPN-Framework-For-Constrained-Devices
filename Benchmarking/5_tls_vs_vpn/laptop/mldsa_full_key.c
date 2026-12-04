/* Rewrites an ML-DSA-44 private key file from the short "seed only" form (32 bytes, what Python's
 * cryptography library writes) to the full form (2,560 bytes).
 *
 * Why: with a seed-only key, wolfSSL rebuilds the full key from the seed before EVERY signature.
 * That costs time and about 28 KB of extra memory in each handshake. Our VPN builds the full key
 * once at start-up and keeps it, so TLS gets the full key too, for a fair comparison.
 * Used by make_certs.py.
 *
 *   ./mldsa_full_key in.der out.der
 */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char** argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s in.der out.der\n", argv[0]); return 2; }
    static unsigned char in[8192], out[8192];
    FILE* f = fopen(argv[1], "rb");
    if (!f) { perror(argv[1]); return 1; }
    word32 inLen = (word32)fread(in, 1, sizeof(in), f), idx = 0;
    fclose(f);

    static wc_MlDsaKey key;
    wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID);
    wc_MlDsaKey_SetParams(&key, WC_ML_DSA_44);
    int ret = wc_MlDsaKey_PrivateKeyDecode(&key, in, inLen, &idx);
    if (ret != 0) { fprintf(stderr, "cannot read %s (error %d)\n", argv[1], ret); return 1; }
    int outLen = wc_MlDsaKey_PrivateKeyToDer(&key, out, sizeof(out));
    if (outLen <= 0) { fprintf(stderr, "cannot write the full key (error %d)\n", outLen); return 1; }
    wc_MlDsaKey_Free(&key);

    f = fopen(argv[2], "wb");
    if (!f || fwrite(out, 1, outLen, f) != (size_t)outLen) { perror(argv[2]); return 1; }
    fclose(f);
    return 0;
}
