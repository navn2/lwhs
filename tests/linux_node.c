/*
 * linux_node.c - run the C protocol on a laptop, for testing before flashing.
 *
 *   ./linux_node server 5000              (waits for clients forever)
 *   ./linux_node client 127.0.0.1 5000    (handshake, 1000 messages, exit)
 *   ./linux_node client 127.0.0.1 5000 badpsk   (should be rejected)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include "lwhs.h"
#include "lwhs_platform.h"

#define CLIENT_ID 0x00000001u
#define SERVER_ID 0x00000100u
static const uint8_t PSK[32] = {
    0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,
    0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f };

static int lookup(uint32_t id, uint8_t out[LWHS_PSK_LEN])
{
    if (id != CLIENT_ID) return -1;
    memcpy(out, PSK, LWHS_PSK_LEN);
    return 0;
}

static int run_server(int port)
{
    int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(ls, (void *)&a, sizeof a) || listen(ls, 4)) { perror("bind"); return 1; }
    printf("C server on :%d\n", port);
    for (;;) {
        int fd = accept(ls, NULL, NULL);
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        /* same ping phase as the ESP32 firmware: echo 'P' until 'H' */
        uint8_t b = 0;
        while (recv(fd, &b, 1, 0) == 1 && b == 'P') send(fd, &b, 1, 0);
        if (b != 'H') { close(fd); continue; }
        lwhs_session_t s;
        int ret = lwhs_server_handshake(fd, SERVER_ID, lookup, &s);
        if (ret) { printf("ABORT: %s\n", lwhs_strerror(ret)); fflush(stdout); close(fd); continue; }
        uint8_t buf[LWHS_MAX_PLAINTEXT];
        size_t n;
        int count = 0;
        while ((ret = lwhs_recv(&s, buf, sizeof buf, &n)) == LWHS_OK) {
            uint8_t reply[LWHS_MAX_PLAINTEXT];
            memcpy(reply, "echo:", 5);
            size_t m = n + 5 > sizeof reply ? sizeof reply : n + 5;
            memcpy(reply + 5, buf, m - 5);
            if (lwhs_send(&s, reply, m)) break;
            count++;
        }
        printf("session from client %08x: %d messages, ended with: %s\n",
               (unsigned)s.peer_id, count, lwhs_strerror(ret));
        fflush(stdout);
        lwhs_close(&s);
        close(fd);
    }
}

static int run_client(const char *host, int port, int badpsk, int msgs)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, host, &a.sin_addr);
    if (connect(fd, (void *)&a, sizeof a)) { perror("connect"); return 1; }
    { int one = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one); }

    uint8_t psk[32];
    memcpy(psk, PSK, 32);
    if (badpsk) psk[0] ^= 1;

    send(fd, "H", 1, 0);              /* skip the ping phase, start the handshake */
    lwhs_bytes_tx = lwhs_bytes_rx = 0;
    lwhs_crypto_us = 0;
    uint64_t t0 = lwhs_now_us();
    lwhs_session_t s;
    int ret = lwhs_client_handshake(fd, CLIENT_ID, SERVER_ID, psk, &s);
    uint64_t t1 = lwhs_now_us();
    if (ret) { printf("ABORT: %s\n", lwhs_strerror(ret)); close(fd); return 2; }
    printf("handshake OK: %llu us total, %llu us crypto, %u B sent, %u B received\n",
           (unsigned long long)(t1 - t0), (unsigned long long)lwhs_crypto_us,
           (unsigned)lwhs_bytes_tx, (unsigned)lwhs_bytes_rx);

    int ok = 0;
    for (int i = 0; i < msgs; i++) {
        char msg[64], back[LWHS_MAX_PLAINTEXT];
        size_t n;
        int len = snprintf(msg, sizeof msg, "message %d", i);
        if (lwhs_send(&s, (uint8_t *)msg, len)) break;
        if (lwhs_recv(&s, (uint8_t *)back, sizeof back, &n)) break;
        if (n == (size_t)len + 5 && memcmp(back + 5, msg, len) == 0) ok++;
    }
    printf("%d/%d encrypted messages echoed correctly\n", ok, msgs);
    lwhs_close(&s);
    close(fd);
    return ok == msgs ? 0 : 3;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "server")) return run_server(atoi(argv[2]));
    if (argc >= 4 && !strcmp(argv[1], "client"))
        return run_client(argv[2], atoi(argv[3]), argc > 4 && !strcmp(argv[4], "badpsk"),
                          argc > 4 && !strcmp(argv[4], "one") ? 1 : 1000);
    fprintf(stderr, "usage: %s server PORT | client HOST PORT [badpsk|one]\n", argv[0]);
    return 1;
}
