/*
 * linux_tls.c - desktop test of the TLS baselines (apps/node/main/tls_modes.c).
 *   ./linux_tls server cert|psk 12|13 PORT
 *   ./linux_tls client cert|psk 12|13 HOST PORT
 * Run from apps/node/main/certs/ so the PEM files are found.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include "tls_modes.h"
#include "lwhs.h"
#include "lwhs_platform.h"

static char *slurp(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    fseek(f, 0, SEEK_END); long n = ftell(f); rewind(f);
    char *b = calloc(1, n + 1);
    if (fread(b, 1, n, f) != (size_t)n) exit(1);
    fclose(f);
    return b;
}

static const uint8_t PSK[32] = {
    0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,
    0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f };

int main(int argc, char **argv)
{
    if (argc < 5) { fprintf(stderr, "see source\n"); return 1; }
    int server = !strcmp(argv[1], "server");
    tls_cfg_t cfg = {
        .is_server = server, .use_psk = !strcmp(argv[2], "psk"), .tls13 = !strcmp(argv[3], "13"),
        .ca_pem = slurp("ca.crt"),
        .own_cert_pem = slurp(server ? "server.crt" : "client.crt"),
        .own_key_pem = slurp(server ? "server.key" : "client.key"),
        .psk = PSK, .psk_len = 32, .psk_identity = "client-0001",
    };
    int ret = tls_global_init(&cfg);
    if (ret) { printf("init failed -0x%04x\n", -ret); return 1; }

    struct sockaddr_in a = { .sin_family = AF_INET };
    int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    if (server) {
        a.sin_port = htons(atoi(argv[4]));
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        bind(fd, (void *)&a, sizeof a); listen(fd, 1);
        int c = accept(fd, NULL, NULL);
        setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        tls_conn_t t;
        ret = tls_handshake(&t, c);
        if (ret) { printf("server handshake failed -0x%04x\n", -ret); return 1; }
        uint8_t buf[256];
        int n = tls_read(&t, buf, sizeof buf);
        if (n > 0) tls_write(&t, buf, n);
        tls_conn_free(&t); close(c);
        return 0;
    }
    a.sin_port = htons(atoi(argv[5]));
    inet_pton(AF_INET, argv[4], &a.sin_addr);
    if (connect(fd, (void *)&a, sizeof a)) { perror("connect"); return 1; }
    { int one = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one); }
    tls_conn_t t;
    lwhs_bytes_tx = lwhs_bytes_rx = 0;
    uint64_t t0 = lwhs_now_us();
    ret = tls_handshake(&t, fd);
    uint64_t t1 = lwhs_now_us();
    if (ret) { printf("client handshake failed -0x%04x\n", -ret); return 1; }
    printf("%s TLS1.%s handshake OK: %s, %llu us, %u B sent, %u B received\n",
           argv[2], argv[3] + 1, tls_ciphersuite(&t), (unsigned long long)(t1 - t0),
           (unsigned)lwhs_bytes_tx, (unsigned)lwhs_bytes_rx);
    tls_write(&t, (const uint8_t *)"ping", 4);
    uint8_t buf[16];
    int n = tls_read(&t, buf, sizeof buf);
    printf("echo: %.*s\n", n > 0 ? n : 0, buf);
    tls_conn_free(&t);
    close(fd);
    return 0;
}
