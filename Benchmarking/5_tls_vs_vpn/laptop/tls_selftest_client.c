/* Laptop self-test: checks that the TLS server works before the ESP32 is used.
 * Does N full mutual-TLS handshakes, sends one message through each, and prints the
 * median handshake time and the bytes sent each way.
 *
 *   ./tls_selftest_client --mode pqc --host 127.0.0.1 --n 20
 */
#include "common.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <unistd.h>

static int cmp(const void* a, const void* b) {
    double x = *(const double*)a, y = *(const double*)b;
    return (x > y) - (x < y);
}

int main(int argc, char** argv) {
    const char* mode_name = "pqc";
    const char* host = "127.0.0.1";
    int port = 9100, n = 20;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--mode")) mode_name = argv[i + 1];
        else if (!strcmp(argv[i], "--host")) host = argv[i + 1];
        else if (!strcmp(argv[i], "--port")) port = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "--n")) n = atoi(argv[i + 1]);
        else { fprintf(stderr, "unknown option %s\n", argv[i]); return 2; }
    }
    if (n < 1 || n > 1000) n = 20;
    const tls_mode* m = find_mode(mode_name);
    char cert_dir[256];
    snprintf(cert_dir, sizeof(cert_dir), "certs/%s", m->name);

    wolfSSL_Init();
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    setup_ctx(ctx, m, cert_dir, "client");

    double* ms = calloc(n, sizeof(double));
    int good = 0;
    unsigned long sent = 0, received = 0;
    for (int i = 0; i < n; i++) {
        int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
        inet_pton(AF_INET, host, &a.sin_addr);
        if (connect(s, (struct sockaddr*)&a, sizeof(a)) < 0) { perror("connect"); return 1; }
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        /* timed from wolfSSL_new(): the client makes its key share there, as the ESP32 test does */
        double t0 = now_ms();
        WOLFSSL* ssl = wolfSSL_new(ctx);
        if (!ssl || wolfSSL_UseKeyShare(ssl, m->group) != WOLFSSL_SUCCESS) { fprintf(stderr, "key share failed\n"); return 1; }
        io_ctx io = { .fd = s };
        attach_io(ssl, &io);
        int ret = wolfSSL_connect(ssl);
        double t1 = now_ms();
        if (ret != WOLFSSL_SUCCESS) {
            char err[80];
            wolfSSL_ERR_error_string(wolfSSL_get_error(ssl, ret), err);
            fprintf(stderr, "handshake %d failed: %s\n", i + 1, err);
        } else {
            unsigned long hs_sent = io.sent, hs_recv = io.received;
            char back[64] = { 0 };
            const char msg[] = "hello through TLS";
            wolfSSL_write(ssl, msg, sizeof(msg));
            int got = wolfSSL_read(ssl, back, sizeof(back));
            if (got == (int)sizeof(msg) && memcmp(back, msg, sizeof(msg)) == 0) {
                ms[good++] = t1 - t0;
                sent = hs_sent;
                received = hs_recv;
                if (good == 1)
                    printf("first handshake: group %s, cipher %s, echo OK\n",
                           wolfSSL_get_curve_name(ssl), wolfSSL_get_cipher(ssl));
            } else {
                fprintf(stderr, "handshake %d: echo did not come back\n", i + 1);
            }
        }
        wolfSSL_shutdown(ssl);
        wolfSSL_free(ssl);
        close(s);
    }
    if (good == 0) { printf("FAILED: no handshake worked\n"); return 1; }
    qsort(ms, good, sizeof(double), cmp);
    printf("%s: %d/%d handshakes OK | median %.2f ms | client sent %lu B, received %lu B, total %lu B\n",
           m->name, good, n, ms[good / 2], sent, received, sent + received);
    return good == n ? 0 : 1;
}
