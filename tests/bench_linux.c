/*
 * bench_linux.c - preliminary desktop benchmark (x86-64, loopback TCP).
 *
 *   ./bench_linux ours|tls_psk|tls_cert N     -> CSV on stdout
 *
 * A forked child is the server; the parent is the client and is the side
 * measured (same as on the ESP32). Heap is tracked by wrapping calloc/free
 * (link with -Wl,--wrap=calloc -Wl,--wrap=free), which is what mbedTLS uses.
 * Run from apps/node/main/certs/ so the PEM files are found.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <malloc.h>
#include <signal.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include "lwhs.h"
#include "lwhs_platform.h"
#include "tls_modes.h"

/* ---------------- heap tracking ---------------- */
static long cur_heap, peak_heap;
void *__real_calloc(size_t n, size_t s);
void __real_free(void *p);
void *__wrap_calloc(size_t n, size_t s)
{
    void *p = __real_calloc(n, s);
    if (p) {
        cur_heap += (long)malloc_usable_size(p);
        if (cur_heap > peak_heap) peak_heap = cur_heap;
    }
    return p;
}
void __wrap_free(void *p)
{
    if (p) cur_heap -= (long)malloc_usable_size(p);
    __real_free(p);
}

static char *slurp(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    fseek(f, 0, SEEK_END); long n = ftell(f); rewind(f);
    char *b = __real_calloc(1, n + 1);
    if (fread(b, 1, n, f) != (size_t)n) exit(1);
    fclose(f);
    return b;
}

#define CLIENT_ID 0x00000001u
#define SERVER_ID 0x00000100u
static const uint8_t PSK[32] = {
    0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,
    0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f };
static int lookup(uint32_t id, uint8_t out[32])
{
    if (id != CLIENT_ID) return -1;
    memcpy(out, PSK, 32);
    return 0;
}

static int mode_ours;

static void init_tls(int is_server, int use_psk)
{
    tls_cfg_t c = {
        .is_server = is_server, .use_psk = use_psk,
        .ca_pem = slurp("ca.crt"),
        .own_cert_pem = slurp(is_server ? "server.crt" : "client.crt"),
        .own_key_pem = slurp(is_server ? "server.key" : "client.key"),
        .psk = PSK, .psk_len = 32, .psk_identity = "client-0001",
    };
    if (tls_global_init(&c)) { fprintf(stderr, "tls init failed\n"); exit(1); }
}

static void server(int ls, int n)
{
    uint8_t buf[256];
    for (int i = 0; i < n; i++) {
        int fd = accept(ls, NULL, NULL), one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        if (mode_ours) {
            lwhs_session_t s; size_t m;
            if (lwhs_server_handshake(fd, SERVER_ID, lookup, &s) == 0 &&
                lwhs_recv(&s, buf, sizeof buf, &m) == 0)
                lwhs_send(&s, buf, m);
            lwhs_close(&s);
        } else {
            tls_conn_t t;
            if (tls_handshake(&t, fd) == 0) {
                int m = tls_read(&t, buf, sizeof buf);
                if (m > 0) tls_write(&t, buf, m);
            }
            tls_conn_free(&t);
        }
        close(fd);
    }
    exit(0);
}

int main(int argc, char **argv)
{
    const char *mode = argv[1];
    int n = atoi(argv[2]);
    mode_ours = !strcmp(mode, "ours");
    int use_psk = !strcmp(mode, "tls_psk");

    int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = 0 };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    bind(ls, (void *)&a, sizeof a);
    listen(ls, 8);
    socklen_t al = sizeof a;
    getsockname(ls, (void *)&a, &al);

    pid_t pid = fork();
    if (pid == 0) {
        if (!mode_ours) init_tls(1, use_psk);
        server(ls, n);
    }
    close(ls);
    if (!mode_ours) init_tls(0, use_psk);

    printf("mode,run,ok,hs_us,crypto_us,heap_bytes,tx_bytes,rx_bytes,echo_ok\n");
    for (int i = 0; i < n; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        while (connect(fd, (void *)&a, sizeof a)) usleep(1000);
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);

        lwhs_session_t s; tls_conn_t t;
        lwhs_bytes_tx = lwhs_bytes_rx = 0;
        lwhs_crypto_us = 0;
        long base = cur_heap; peak_heap = cur_heap;
        uint64_t t0 = lwhs_now_us();
        int ret = mode_ours ? lwhs_client_handshake(fd, CLIENT_ID, SERVER_ID, PSK, &s)
                            : tls_handshake(&t, fd);
        uint64_t t1 = lwhs_now_us();
        long heap = peak_heap - base;
        uint32_t tx = lwhs_bytes_tx, rx = lwhs_bytes_rx;
        uint64_t cus = lwhs_crypto_us;

        int echo_ok = 0;
        uint8_t back[64]; size_t m = 0;
        if (ret == 0) {
            if (mode_ours) {
                if (lwhs_send(&s, (const uint8_t *)"sensor:23.5C", 12) == 0 &&
                    lwhs_recv(&s, back, sizeof back, &m) == 0)
                    echo_ok = (m == 12 && !memcmp(back, "sensor:23.5C", 12));
                lwhs_close(&s);
            } else {
                tls_write(&t, (const uint8_t *)"sensor:23.5C", 12);
                int r = tls_read(&t, back, sizeof back);
                echo_ok = (r == 12 && !memcmp(back, "sensor:23.5C", 12));
                tls_conn_free(&t);
            }
        }
        close(fd);
        printf("%s,%d,%d,%llu,%llu,%ld,%u,%u,%d\n", mode, i, ret == 0,
               (unsigned long long)(t1 - t0), (unsigned long long)cus, heap, tx, rx, echo_ok);
    }
    waitpid(pid, NULL, 0);
    return 0;
}
