/*
 * lwhs_handshake.c - framing + the 3-message handshake.
 *
 *   Client                                   Server
 *   ClientHello  type|ver|ID_c|N_c|pub_c  -->            (54 bytes)
 *                <--  ServerHello type|ID_s|N_s|pub_s|MAC_s (69 bytes)
 *   ClientFinished type|MAC_c           -->            (17 bytes)
 *
 * Every frame on the wire is: length (2 bytes, big-endian) | payload.
 */
#include <string.h>
#include <errno.h>
#include "lwhs.h"
#include "lwhs_platform.h"
#include "mbedtls/constant_time.h"

#ifdef ESP_PLATFORM
#include "lwip/sockets.h"
#else
#include <sys/socket.h>
#endif

volatile uint32_t lwhs_bytes_tx = 0;
volatile uint32_t lwhs_bytes_rx = 0;

/* ------------------------------------------------------------ socket helpers */
static int send_all(int fd, const uint8_t *buf, size_t len)
{
    while (len > 0) {
        int n = send(fd, buf, len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return LWHS_ERR_IO;
        buf += n;
        len -= (size_t)n;
        lwhs_bytes_tx += (uint32_t)n;
    }
    return LWHS_OK;
}

static int recv_exact(int fd, uint8_t *buf, size_t len)
{
    while (len > 0) {
        int n = recv(fd, buf, len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return LWHS_ERR_IO;     /* 0 = peer closed */
        buf += n;
        len -= (size_t)n;
        lwhs_bytes_rx += (uint32_t)n;
    }
    return LWHS_OK;
}

int lwhs_send_frame(int fd, const uint8_t *buf, size_t len)
{
    /* Header and payload go out in ONE send() so TCP doesn't split them
     * into two small segments (which Nagle's algorithm would delay). */
    uint8_t out[2 + LWHS_MAX_FRAME];
    if (len > LWHS_MAX_FRAME) return LWHS_ERR_TOO_BIG;
    out[0] = (uint8_t)(len >> 8);
    out[1] = (uint8_t)len;
    memcpy(out + 2, buf, len);
    return send_all(fd, out, len + 2);
}

int lwhs_recv_frame(int fd, uint8_t *buf, size_t cap, size_t *out_len)
{
    uint8_t hdr[2];
    int ret = recv_exact(fd, hdr, 2);
    if (ret) return ret;
    size_t len = ((size_t)hdr[0] << 8) | hdr[1];
    if (len > cap) return LWHS_ERR_TOO_BIG;   /* never read more than our buffer */
    ret = recv_exact(fd, buf, len);
    if (ret) return ret;
    *out_len = len;
    return LWHS_OK;
}

/* ------------------------------------------------------------ byte helpers */
static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static void fill_session(lwhs_session_t *s, int fd, int is_client, uint32_t peer,
                         const lwhs_keys_t *k)
{
    memset(s, 0, sizeof *s);
    s->fd = fd;
    s->is_client = is_client;
    s->peer_id = peer;
    if (is_client) {
        memcpy(s->tx_key, k->k_c2s, LWHS_KEY_LEN); memcpy(s->tx_iv, k->iv_c2s, LWHS_IV_LEN);
        memcpy(s->rx_key, k->k_s2c, LWHS_KEY_LEN); memcpy(s->rx_iv, k->iv_s2c, LWHS_IV_LEN);
    } else {
        memcpy(s->tx_key, k->k_s2c, LWHS_KEY_LEN); memcpy(s->tx_iv, k->iv_s2c, LWHS_IV_LEN);
        memcpy(s->rx_key, k->k_c2s, LWHS_KEY_LEN); memcpy(s->rx_iv, k->iv_c2s, LWHS_IV_LEN);
    }
}

/* ------------------------------------------------------------ client */
int lwhs_client_handshake(int fd, uint32_t my_id, uint32_t expected_server_id,
                          const uint8_t psk[LWHS_PSK_LEN], lwhs_session_t *s)
{
    uint8_t priv[LWHS_PRIV_LEN], ss[32];
    uint8_t ch[LWHS_CH_LEN], sh[LWHS_SH_LEN], cf[LWHS_CF_LEN];
    lwhs_keys_t k;
    size_t n;
    int ret;

    /* 1. Fresh ephemeral key + nonce, build ClientHello */
    lwhs_random(priv, sizeof priv);
    ch[0] = LWHS_T_CLIENT_HELLO;
    ch[1] = LWHS_VERSION;
    put_u32(ch + 2, my_id);
    lwhs_random(ch + 6, LWHS_NONCE_LEN);
    ret = lwhs_x25519_public(priv, ch + 22);
    if (ret) goto out;

    /* 2. Send it, wait for ServerHello */
    if ((ret = lwhs_send_frame(fd, ch, sizeof ch))) goto out;
    if ((ret = lwhs_recv_frame(fd, sh, sizeof sh, &n))) goto out;
    if (n != LWHS_SH_LEN || sh[0] != LWHS_T_SERVER_HELLO) { ret = LWHS_ERR_FORMAT; goto out; }
    if (get_u32(sh + 1) != expected_server_id) { ret = LWHS_ERR_UNKNOWN_ID; goto out; }

    /* 3. ECDH + key schedule, check the server's MAC */
    if ((ret = lwhs_x25519_shared(priv, sh + 21, ss))) goto out;
    if ((ret = lwhs_key_schedule(ss, psk, ch, sh, &k))) goto out;
    if (mbedtls_ct_memcmp(k.mac_s, sh + 53, LWHS_MAC_LEN) != 0) { ret = LWHS_ERR_MAC; goto out; }

    /* 4. Send ClientFinished */
    cf[0] = LWHS_T_CLIENT_FIN;
    memcpy(cf + 1, k.mac_c, LWHS_MAC_LEN);
    if ((ret = lwhs_send_frame(fd, cf, sizeof cf))) goto out;

    fill_session(s, fd, 1, expected_server_id, &k);
    ret = LWHS_OK;
out:
    /* Forward secrecy: the ephemeral key and secrets must not outlive the handshake */
    lwhs_wipe(priv, sizeof priv);
    lwhs_wipe(ss, sizeof ss);
    lwhs_wipe(&k, sizeof k);
    return ret;
}

/* ------------------------------------------------------------ server */
int lwhs_server_handshake(int fd, uint32_t my_id, lwhs_psk_lookup_fn lookup,
                          lwhs_session_t *s)
{
    uint8_t priv[LWHS_PRIV_LEN], ss[32], psk[LWHS_PSK_LEN];
    uint8_t ch[LWHS_CH_LEN], sh[LWHS_SH_LEN], cf[LWHS_CF_LEN];
    lwhs_keys_t k;
    uint32_t client_id;
    size_t n;
    int ret;

    /* 1. Receive and validate ClientHello */
    if ((ret = lwhs_recv_frame(fd, ch, sizeof ch, &n))) goto out;
    if (n != LWHS_CH_LEN || ch[0] != LWHS_T_CLIENT_HELLO || ch[1] != LWHS_VERSION) {
        ret = LWHS_ERR_FORMAT; goto out;
    }
    client_id = get_u32(ch + 2);
    if (lookup(client_id, psk) != 0) { ret = LWHS_ERR_UNKNOWN_ID; goto out; }

    /* 2. Our ephemeral key + nonce, build ServerHello body */
    lwhs_random(priv, sizeof priv);
    sh[0] = LWHS_T_SERVER_HELLO;
    put_u32(sh + 1, my_id);
    lwhs_random(sh + 5, LWHS_NONCE_LEN);
    if ((ret = lwhs_x25519_public(priv, sh + 21))) goto out;

    /* 3. ECDH + key schedule. TH1 ignores the MAC bytes, so compute keys,
     *    write MAC_s into the message, then recompute so TH2 covers it. */
    if ((ret = lwhs_x25519_shared(priv, ch + 22, ss))) goto out;
    memset(sh + 53, 0, LWHS_MAC_LEN);
    if ((ret = lwhs_key_schedule(ss, psk, ch, sh, &k))) goto out;
    memcpy(sh + 53, k.mac_s, LWHS_MAC_LEN);
    if ((ret = lwhs_key_schedule(ss, psk, ch, sh, &k))) goto out;

    /* 4. Send ServerHello, wait for ClientFinished and check it */
    if ((ret = lwhs_send_frame(fd, sh, sizeof sh))) goto out;
    if ((ret = lwhs_recv_frame(fd, cf, sizeof cf, &n))) goto out;
    if (n != LWHS_CF_LEN || cf[0] != LWHS_T_CLIENT_FIN) { ret = LWHS_ERR_FORMAT; goto out; }
    if (mbedtls_ct_memcmp(k.mac_c, cf + 1, LWHS_MAC_LEN) != 0) { ret = LWHS_ERR_MAC; goto out; }

    fill_session(s, fd, 0, client_id, &k);
    ret = LWHS_OK;
out:
    lwhs_wipe(priv, sizeof priv);
    lwhs_wipe(ss, sizeof ss);
    lwhs_wipe(psk, sizeof psk);
    lwhs_wipe(&k, sizeof k);
    return ret;
}
