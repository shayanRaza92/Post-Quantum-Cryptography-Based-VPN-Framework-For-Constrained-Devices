/* Shared helpers for the laptop TLS server and the laptop self-test client. */
#ifndef FYP_TLS_COMMON_H
#define FYP_TLS_COMMON_H

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>

/* The two modes, matching our two VPNs */
typedef struct {
    const char* name;      /* "classical" or "pqc" */
    int         group;     /* the only key exchange group that is offered and accepted */
    const char* group_name;
} tls_mode;

static const tls_mode MODES[] = {
    { "classical", WOLFSSL_ECC_X25519, "X25519 + Ed25519 certificates" },
    { "pqc",       WOLFSSL_ML_KEM_512, "ML-KEM-512 + ML-DSA-44 certificates" },
};

static const char* CIPHER = "TLS13-AES256-GCM-SHA384";

static const tls_mode* find_mode(const char* name) {
    for (size_t i = 0; i < sizeof(MODES) / sizeof(MODES[0]); i++)
        if (strcmp(MODES[i].name, name) == 0) return &MODES[i];
    fprintf(stderr, "unknown mode '%s' (use classical or pqc)\n", name);
    exit(2);
}

/* Read a whole file into memory (wolfSSL is built without file support) */
static unsigned char* read_file(const char* dir, const char* file, long* len) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, file);
    FILE* f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "cannot open %s (run make_certs.py first)\n", path); exit(1); }
    fseek(f, 0, SEEK_END);
    *len = ftell(f);
    rewind(f);
    unsigned char* buf = malloc(*len);
    if (fread(buf, 1, *len, f) != (size_t)*len) { fprintf(stderr, "cannot read %s\n", path); exit(1); }
    fclose(f);
    return buf;
}

static void load_der(WOLFSSL_CTX* ctx, const char* dir, const char* role) {
    long n;
    unsigned char* b;
    char name[64];
    b = read_file(dir, "ca_cert.der", &n);
    if (wolfSSL_CTX_load_verify_buffer(ctx, b, n, WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS) {
        fprintf(stderr, "loading the CA certificate failed\n"); exit(1);
    }
    free(b);
    snprintf(name, sizeof(name), "%s_cert.der", role);
    b = read_file(dir, name, &n);
    if (wolfSSL_CTX_use_certificate_buffer(ctx, b, n, WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS) {
        fprintf(stderr, "loading %s failed\n", name); exit(1);
    }
    free(b);
    snprintf(name, sizeof(name), "%s_key.der", role);
    b = read_file(dir, name, &n);
    if (wolfSSL_CTX_use_PrivateKey_buffer(ctx, b, n, WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS) {
        fprintf(stderr, "loading %s failed\n", name); exit(1);
    }
    free(b);
}

/* Both sides must prove who they are (mutual authentication), with one cipher and one group */
static void setup_ctx(WOLFSSL_CTX* ctx, const tls_mode* m, const char* cert_dir, const char* role) {
    load_der(ctx, cert_dir, role);
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    if (wolfSSL_CTX_set_cipher_list(ctx, CIPHER) != WOLFSSL_SUCCESS) {
        fprintf(stderr, "setting the cipher failed\n"); exit(1);
    }
    int group = m->group;
    if (wolfSSL_CTX_set_groups(ctx, &group, 1) != WOLFSSL_SUCCESS) {
        fprintf(stderr, "setting the key exchange group failed\n"); exit(1);
    }
}

/* Our own send/receive, so every byte on the wire is counted */
typedef struct { int fd; unsigned long sent, received; } io_ctx;

static int io_recv(WOLFSSL* ssl, char* buf, int sz, void* c) {
    (void)ssl;
    io_ctx* io = (io_ctx*)c;
    int n = (int)recv(io->fd, buf, sz, 0);
    if (n > 0) { io->received += n; return n; }
    if (n == 0) return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    if (errno == EINTR) return WOLFSSL_CBIO_ERR_ISR;
    if (errno == ECONNRESET) return WOLFSSL_CBIO_ERR_CONN_RST;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return WOLFSSL_CBIO_ERR_TIMEOUT;   /* 10 s timeout */
    return WOLFSSL_CBIO_ERR_GENERAL;
}

static int io_send(WOLFSSL* ssl, char* buf, int sz, void* c) {
    (void)ssl;
    io_ctx* io = (io_ctx*)c;
    int n = (int)send(io->fd, buf, sz, MSG_NOSIGNAL);
    if (n > 0) { io->sent += n; return n; }
    if (errno == EINTR) return WOLFSSL_CBIO_ERR_ISR;
    if (errno == EPIPE || errno == ECONNRESET) return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    return WOLFSSL_CBIO_ERR_GENERAL;
}

static void attach_io(WOLFSSL* ssl, io_ctx* io) {
    wolfSSL_SSLSetIORecv(ssl, io_recv);
    wolfSSL_SSLSetIOSend(ssl, io_send);
    wolfSSL_SetIOReadCtx(ssl, io);
    wolfSSL_SetIOWriteCtx(ssl, io);
}

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

#endif
