/*
 * main.c - one firmware, configured (menuconfig, or the files in cfg/) as:
 *   role: client | server
 *   mode: plain | ours | tls_cert | tls_psk | vectest
 *
 * Every connection goes: TCP connect -> 5 x 1-byte ping (measures RTT)
 *   -> 'H' -> handshake (timed) -> encrypted echo messages -> close.
 * The client prints one CSV line per handshake.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_timer.h"
#include "lwip/sockets.h"
#include "lwhs.h"
#include "wifi.h"
#include "bench.h"
#include "tls_modes.h"

/* ---------------- provisioning (in a real product this lives in encrypted flash) */
#define CLIENT_ID 0x00000001u
#define SERVER_ID 0x00000100u
static const uint8_t PSK[LWHS_PSK_LEN] = {
    0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,
    0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f };
#define PSK_IDENTITY "client-0001"

extern const char ca_crt_start[]     asm("_binary_ca_crt_start");
extern const char server_crt_start[] asm("_binary_server_crt_start");
extern const char server_key_start[] asm("_binary_server_key_start");
extern const char client_crt_start[] asm("_binary_client_crt_start");
extern const char client_key_start[] asm("_binary_client_key_start");

int lwhs_run_vector_tests(void);   /* tests/test_vectors.c */

#if defined(CONFIG_LWHS_MODE_PLAIN)
#define MODE_NAME "plain"
#elif defined(CONFIG_LWHS_MODE_OURS)
#define MODE_NAME "ours"
#elif defined(CONFIG_LWHS_MODE_TLS_CERT)
#define MODE_NAME "tls_cert"
#elif defined(CONFIG_LWHS_MODE_TLS_PSK)
#define MODE_NAME "tls_psk"
#else
#define MODE_NAME "vectest"
#endif

/* ---------------- one connection, whatever the mode */
typedef struct {
    int fd;
    lwhs_session_t lw;
    tls_conn_t tls;
} conn_t;

__attribute__((unused)) static int lookup_psk(uint32_t id, uint8_t out[LWHS_PSK_LEN])
{
    if (id != CLIENT_ID) return -1;
    memcpy(out, PSK, LWHS_PSK_LEN);
    return 0;
}

static int conn_handshake(conn_t *c, int is_server)
{
#if defined(CONFIG_LWHS_MODE_OURS)
    return is_server ? lwhs_server_handshake(c->fd, SERVER_ID, lookup_psk, &c->lw)
                     : lwhs_client_handshake(c->fd, CLIENT_ID, SERVER_ID, PSK, &c->lw);
#elif defined(CONFIG_LWHS_MODE_TLS_CERT) || defined(CONFIG_LWHS_MODE_TLS_PSK)
    (void)is_server;
    return tls_handshake(&c->tls, c->fd);
#else
    (void)c; (void)is_server;
    return 0;                       /* plain: no handshake */
#endif
}

static int conn_send(conn_t *c, const uint8_t *buf, size_t len)
{
#if defined(CONFIG_LWHS_MODE_OURS)
    return lwhs_send(&c->lw, buf, len);
#elif defined(CONFIG_LWHS_MODE_TLS_CERT) || defined(CONFIG_LWHS_MODE_TLS_PSK)
    return tls_write(&c->tls, buf, len) == (int)len ? 0 : -1;
#else
    return lwhs_send_frame(c->fd, buf, len);
#endif
}

static int conn_recv(conn_t *c, uint8_t *buf, size_t cap, size_t *n)
{
#if defined(CONFIG_LWHS_MODE_OURS)
    return lwhs_recv(&c->lw, buf, cap, n);
#elif defined(CONFIG_LWHS_MODE_TLS_CERT) || defined(CONFIG_LWHS_MODE_TLS_PSK)
    int r = tls_read(&c->tls, buf, cap);
    if (r <= 0) return -1;
    *n = (size_t)r;
    return 0;
#else
    return lwhs_recv_frame(c->fd, buf, cap, n);
#endif
}

static void conn_close(conn_t *c)
{
#if defined(CONFIG_LWHS_MODE_OURS)
    lwhs_close(&c->lw);
#elif defined(CONFIG_LWHS_MODE_TLS_CERT) || defined(CONFIG_LWHS_MODE_TLS_PSK)
    tls_conn_free(&c->tls);
#endif
    shutdown(c->fd, SHUT_RDWR);
    close(c->fd);
}

static void set_nodelay(int fd)
{
    int one = 1;   /* send small handshake messages immediately (no Nagle delay) */
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    /* never block forever on a silent or malicious peer */
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
}

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

/* ---------------- server */
__attribute__((unused)) static void run_server(void)
{
    int ls = socket(AF_INET, SOCK_STREAM, IPPROTO_IP), one = 1;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(CONFIG_LWHS_PORT),
                             .sin_addr.s_addr = htonl(INADDR_ANY) };
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 2)) {
        printf("bind/listen failed\n");
        return;
    }
    printf("SERVER mode=%s listening on port %d\n", MODE_NAME, CONFIG_LWHS_PORT);

    static uint8_t buf[LWHS_MAX_PLAINTEXT];
    for (;;) {
        conn_t c = { .fd = accept(ls, NULL, NULL) };
        if (c.fd < 0) continue;
        set_nodelay(c.fd);

        /* ping phase: echo 'P' bytes until the client sends 'H' */
        uint8_t b;
        while (recv(c.fd, &b, 1, 0) == 1 && b == 'P') send(c.fd, &b, 1, 0);
        if (b != 'H') { close(c.fd); continue; }

        int ret = conn_handshake(&c, 1);
        if (ret) {
            printf("HANDSHAKE_FAIL %d (%s)\n", ret, ret < 0 && ret > -9 ? lwhs_strerror(ret) : "mbedtls");
            close(c.fd);
            continue;
        }
        size_t n;
        int count = 0, rr;
        while ((rr = conn_recv(&c, buf, sizeof buf, &n)) == 0) {
            if (conn_send(&c, buf, n)) break;   /* echo back */
            count++;
        }
        /* In ours mode, say WHY the session ended (replay, bad tag, peer closed...) */
        printf("session closed after %d messages (%s)\n", count,
               (rr < 0 && rr > -9) ? lwhs_strerror(rr) : "peer closed / TLS error");
        conn_close(&c);
    }
}

/* ---------------- client: the benchmark */
static int connect_server(void)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(CONFIG_LWHS_PORT) };
    inet_pton(AF_INET, CONFIG_LWHS_SERVER_IP, &a.sin_addr);
    for (;;) {
        int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
        if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0) {
            set_nodelay(fd);
            return fd;
        }
        close(fd);
        printf("server not reachable at %s:%d, retrying in 1 s\n",
               CONFIG_LWHS_SERVER_IP, CONFIG_LWHS_PORT);
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}

static uint32_t measure_rtt(int fd)
{
    uint32_t t[5];
    uint8_t p = 'P';
    for (int i = 0; i < 5; i++) {
        int64_t s = esp_timer_get_time();
        send(fd, &p, 1, 0);
        recv(fd, &p, 1, 0);
        t[i] = (uint32_t)(esp_timer_get_time() - s);
    }
    qsort(t, 5, sizeof t[0], cmp_u32);
    p = 'H';
    send(fd, &p, 1, 0);       /* tell the server to start the handshake */
    return t[2];              /* median */
}

__attribute__((unused)) static void run_client(void)
{
    static uint8_t out[64], back[LWHS_MAX_PLAINTEXT];
    printf("CLIENT mode=%s -> %s:%d, %d runs\n", MODE_NAME, CONFIG_LWHS_SERVER_IP,
           CONFIG_LWHS_PORT, CONFIG_LWHS_RUNS);
    bench_print_header();

    for (int run = 0; run < CONFIG_LWHS_RUNS; run++) {
        conn_t c = { .fd = connect_server() };
        uint32_t rtt = measure_rtt(c.fd);

        bench_rec_t r;
        bench_begin();
        int ret = conn_handshake(&c, 0);
        bench_end(&r);

        /* Run 0 pushes 1000 messages to prove the data path; later runs send 1 */
        int msgs = (run == 0) ? 1000 : 1, ok_msgs = 0;
        for (int i = 0; ret == 0 && i < msgs; i++) {
            int len = snprintf((char *)out, sizeof out, "msg %d of run %d", i, run);
            size_t n;
            if (conn_send(&c, out, len) || conn_recv(&c, back, sizeof back, &n)) break;
            if (n == (size_t)len && memcmp(out, back, len) == 0) ok_msgs++;
        }
        bench_print_row(MODE_NAME, run, ret == 0, rtt, &r, ok_msgs, msgs);
        if (ret) printf("HANDSHAKE_FAIL %d\n", ret);
        conn_close(&c);
        vTaskDelay(pdMS_TO_TICKS(200));
    }
    printf("DONE mode=%s stack_free_min=%u bytes\n", MODE_NAME,
           (unsigned)uxTaskGetStackHighWaterMark(NULL));
}

void app_main(void)
{
#if defined(CONFIG_LWHS_MODE_VECTEST)
    lwhs_run_vector_tests();
    return;
#endif

#if defined(CONFIG_LWHS_MODE_TLS_CERT) || defined(CONFIG_LWHS_MODE_TLS_PSK)
    {
#if defined(CONFIG_LWHS_ROLE_SERVER)
        const int is_server = 1;
#else
        const int is_server = 0;
#endif
        tls_cfg_t tc = {
            .is_server = is_server,
#if defined(CONFIG_LWHS_MODE_TLS_PSK)
            .use_psk = 1,
#endif
#if defined(CONFIG_LWHS_TLS13)
            .tls13 = 1,
#endif
            .ca_pem = ca_crt_start,
            .own_cert_pem = is_server ? server_crt_start : client_crt_start,
            .own_key_pem = is_server ? server_key_start : client_key_start,
            .psk = PSK, .psk_len = LWHS_PSK_LEN, .psk_identity = PSK_IDENTITY,
        };
        int ret = tls_global_init(&tc);
        if (ret) {
            printf("tls_global_init failed: -0x%04x\n", -ret);
            return;
        }
    }
#endif
    wifi_connect_blocking();
#if defined(CONFIG_LWHS_ROLE_SERVER)
    run_server();
#else
    run_client();
#endif
}
