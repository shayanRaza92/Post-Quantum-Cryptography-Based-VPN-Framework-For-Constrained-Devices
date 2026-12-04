/* wolfSSL build settings for the TLS-vs-VPN benchmark.
 *
 * The same file is used on the ESP32 (Arduino library) and on the laptop server,
 * so both ends run the same TLS code. Only what the benchmark needs is turned on:
 *
 *   TLS 1.3 only, with mutual authentication (both sides send a certificate)
 *   classical:      X25519 key exchange + Ed25519 certificates   (same as Non_PQC_VPN)
 *   post-quantum:   ML-KEM-512 key exchange + ML-DSA-44 certificates (same as PQC_VPN)
 *   tunnel:         TLS13-AES256-GCM-SHA384 (AES-256-GCM, the same cipher as our VPN)
 */
#ifndef FYP_WOLFSSL_USER_SETTINGS_H
#define FYP_WOLFSSL_USER_SETTINGS_H

#define WOLFSSL_USER_SETTINGS_ID "FYP TLS-vs-VPN benchmark (wolfSSL 5.9.4)"

/* ---- Protocol: TLS 1.3 only ---- */
#define WOLFSSL_TLS13
#define WOLFSSL_NO_TLS12
#define NO_OLD_TLS
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_HKDF
#define HAVE_AEAD
#define NO_SESSION_CACHE          /* every handshake is a full handshake (no resumption) */
#define NO_PSK

/* ---- Tunnel: AES-256-GCM with SHA-384 ---- */
#define HAVE_AESGCM
#define WOLFSSL_AES_256
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512            /* also needed by Ed25519 */
#define NO_AES_128                /* only offer the AES-256 cipher suite */
#define NO_AES_192
#define NO_AES_CBC

/* ---- Classical algorithms ---- */
#define HAVE_CURVE25519
#define HAVE_ED25519

/* ---- Post-quantum algorithms ---- */
#define WOLFSSL_HAVE_MLKEM
#define WOLFSSL_WC_MLKEM
#define WOLFSSL_NO_ML_KEM_768
#define WOLFSSL_NO_ML_KEM_1024
#define WOLFSSL_HAVE_MLDSA
#define WOLFSSL_NO_ML_DSA_65
#define WOLFSSL_NO_ML_DSA_87
#define WOLFSSL_SHA3
#define WOLFSSL_SHAKE128
#define WOLFSSL_SHAKE256

/* ---- Turned off: not used by either side ---- */
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_RC4
#define NO_MD4
#define NO_DES3
#define NO_PWDBASED

/* ---- Certificates ---- */
#define WOLFSSL_ASN_TEMPLATE
#define NO_FILESYSTEM             /* certificates are loaded from memory */
#define NO_ASN_TIME               /* the ESP32 has no clock: do not check certificate dates */

/* ---- Input/output: we give wolfSSL our own send/receive, so we can count the bytes ---- */
#define WOLFSSL_USER_IO
#define SINGLE_THREADED

/* ---- ESP32 (Arduino) only ---- */
#if defined(ARDUINO)
    #define WOLFSSL_SMALL_STACK       /* big buffers go to the heap instead of the task stack */
    /* Low-memory ML-DSA. wolfSSL's fast ML-DSA signing needs one 50 KB block of heap, which the
     * ESP32 does not have free next to Wi-Fi (the first run failed with "out of memory").
     * Low-memory mode needs at most 16 KB at once, but signs about 2 times slower.
     * Test T1 reports the signing time, so this cost is visible in the results. */
    /* Normal-speed X25519/Ed25519. On ESP32 chips wolfSSL otherwise forces its "small" code
     * (356 ms per X25519 operation, 748 ms per Ed25519 verify, measured on our ESP32), because
     * Xtensa compilers "have been seen" to turn the normal code into non-constant-time code.
     * Our VPN's libsodium uses normal-speed code on the same chip, so for a fair speed comparison
     * TLS uses it too. setup_wolfssl.sh makes wolfSSL's settings.h respect this switch.
     * Comment this line out to measure wolfSSL exactly as shipped. */
    #define FYP_FAST_25519

    #ifndef FYP_MLDSA_FAST
        #define WOLFSSL_MLDSA_SIGN_SMALL_MEM
        #define WOLFSSL_MLDSA_VERIFY_SMALL_MEM
    #endif
    #define WOLFSSL_NO_SOCK
    /* Seed from the ESP32 hardware random number generator (defined in the sketch) */
    #ifdef __cplusplus
    extern "C"
    #endif
    int fyp_esp32_random_block(unsigned char* output, unsigned int sz);
    #define CUSTOM_RAND_GENERATE_BLOCK fyp_esp32_random_block
#else
    /* Laptop (Linux): seed from getrandom(), since file support is turned off */
    #define WOLFSSL_GETRANDOM
#endif

#endif /* FYP_WOLFSSL_USER_SETTINGS_H */
