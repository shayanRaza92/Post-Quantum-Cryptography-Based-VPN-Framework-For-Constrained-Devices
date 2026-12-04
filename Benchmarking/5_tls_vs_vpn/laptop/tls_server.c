/* Laptop side of the TLS benchmark: a mutual-TLS 1.3 echo server, plus a plain TCP echo
 * server (the no-encryption baseline, like gateway_benchmark.py --serve does for the VPN).
 *
 *   ./tls_server --mode pqc        ML-KEM-512 + ML-DSA-44
 *   ./tls_server --mode classical  X25519 + Ed25519
 *
 * TLS on port 9100, plain echo on port 9101 (change with --port / --echo-port).
 * One line is printed per handshake, and saved to --log if given.
 */
#include "common.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <sys/time.h>
#include <unistd.h>

static int listen_on(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = INADDR_ANY };
    if (bind(s, (struct sockaddr*)&a, sizeof(a)) < 0 || listen(s, 16) < 0) {
        perror("bind/listen");
        exit(1);
    }
    return s;
}

static void* plain_echo(void* arg) {
    int srv = listen_on(*(int*)arg);
    for (;;) {
        int c = accept(srv, NULL, NULL), one = 1;
        if (c < 0) continue;
        setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        char buf[4096];
        int n;
        while ((n = (int)recv(c, buf, sizeof(buf), 0)) > 0)
            if (send(c, buf, n, MSG_NOSIGNAL) != n) break;
        close(c);
    }
    return NULL;
}

int main(int argc, char** argv) {
    const char* mode_name = "pqc";
    const char* log_path = NULL;
    int port = 9100, echo_port = 9101;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--mode")) mode_name = argv[i + 1];
        else if (!strcmp(argv[i], "--port")) port = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "--echo-port")) echo_port = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "--log")) log_path = argv[i + 1];
        else { fprintf(stderr, "unknown option %s\n", argv[i]); return 2; }
    }
    const tls_mode* m = find_mode(mode_name);
    char cert_dir[256];
    snprintf(cert_dir, sizeof(cert_dir), "certs/%s", m->name);
    signal(SIGPIPE, SIG_IGN);

    wolfSSL_Init();
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    setup_ctx(ctx, m, cert_dir, "server");

    pthread_t t;
    pthread_create(&t, NULL, plain_echo, &echo_port);
    int srv = listen_on(port);
    FILE* log = log_path ? fopen(log_path, "a") : NULL;
    printf("[TLS] %s, %s | mutual TLS 1.3 on port %d, plain echo on port %d | wolfSSL %s\n",
           m->name, m->group_name, port, echo_port, wolfSSL_lib_version());
    printf("[TLS] handshake,ok,server_ms,bytes_sent,bytes_received,group,cipher\n");
    fflush(stdout);

    for (unsigned long count = 1;; count++) {
        int c = accept(srv, NULL, NULL), one = 1;
        if (c < 0) continue;
        setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        /* Give up on a connection that stops sending for 10 s, so one stuck handshake
         * (for example after lost Wi-Fi packets) cannot hold up the next ones */
        struct timeval tv = { .tv_sec = 10 };
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        WOLFSSL* ssl = wolfSSL_new(ctx);
        io_ctx io = { .fd = c };
        attach_io(ssl, &io);
        double t0 = now_ms();
        int ok = wolfSSL_accept(ssl) == WOLFSSL_SUCCESS;
        double t1 = now_ms();
        char line[256];
        if (ok) {
            snprintf(line, sizeof(line), "%lu,1,%.3f,%lu,%lu,%s,%s", count, t1 - t0, io.sent, io.received,
                     wolfSSL_get_curve_name(ssl), wolfSSL_get_cipher(ssl));
        } else {
            char err[80];
            wolfSSL_ERR_error_string(wolfSSL_get_error(ssl, 0), err);
            snprintf(line, sizeof(line), "%lu,0,%.3f,%lu,%lu,FAILED: %s", count, t1 - t0, io.sent, io.received, err);
        }
        printf("[TLS] %s\n", line);
        fflush(stdout);
        if (log) { fprintf(log, "%s\n", line); fflush(log); }
        if (ok) {   /* echo every message back until the ESP32 closes the connection */
            char buf[2048];
            int n;
            while ((n = wolfSSL_read(ssl, buf, sizeof(buf))) > 0)
                if (wolfSSL_write(ssl, buf, n) != n) break;
        }
        wolfSSL_free(ssl);
        close(c);
    }
}
