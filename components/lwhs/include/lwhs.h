/*
 * lwhs.h - Lightweight Handshake (LWHS) public API
 *
 * Portable C: depends only on mbedTLS 3.x and BSD sockets (lwIP on ESP32,
 * POSIX on Linux). Platform hooks live in lwhs_platform.h.
 */
#ifndef LWHS_H
#define LWHS_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Protocol constants (must match python/lwhs_ref.py) ---- */
#define LWHS_VERSION        0x01
#define LWHS_T_CLIENT_HELLO 0x01
#define LWHS_T_SERVER_HELLO 0x02
#define LWHS_T_CLIENT_FIN   0x03

#define LWHS_ID_LEN     4
#define LWHS_NONCE_LEN  16
#define LWHS_PUB_LEN    32   /* X25519 public key */
#define LWHS_PRIV_LEN   32   /* X25519 private key */
#define LWHS_PSK_LEN    32
#define LWHS_MAC_LEN    16   /* truncated HMAC-SHA256 */
#define LWHS_HASH_LEN   32   /* SHA-256 */
#define LWHS_KEY_LEN    16   /* AES-128 */
#define LWHS_IV_LEN     12   /* GCM nonce */
#define LWHS_TAG_LEN    16   /* GCM tag */

#define LWHS_CH_LEN  (1 + 1 + LWHS_ID_LEN + LWHS_NONCE_LEN + LWHS_PUB_LEN)          /* 54 */
#define LWHS_SH_LEN  (1 + LWHS_ID_LEN + LWHS_NONCE_LEN + LWHS_PUB_LEN + LWHS_MAC_LEN) /* 69 */
#define LWHS_SH_BODY_LEN (LWHS_SH_LEN - LWHS_MAC_LEN)                               /* 53 */
#define LWHS_CF_LEN  (1 + LWHS_MAC_LEN)                                             /* 17 */

#define LWHS_REC_HDR_LEN 10           /* seq(8) | length(2) */
#define LWHS_MAX_PLAINTEXT 1024
#define LWHS_MAX_FRAME (LWHS_REC_HDR_LEN + LWHS_MAX_PLAINTEXT + LWHS_TAG_LEN)

/* ---- Error codes ---- */
#define LWHS_OK             0
#define LWHS_ERR_IO        -1   /* socket closed or failed */
#define LWHS_ERR_FORMAT    -2   /* wrong type, version or length */
#define LWHS_ERR_UNKNOWN_ID -3  /* peer ID not provisioned / not expected */
#define LWHS_ERR_MAC       -4   /* Finished MAC mismatch: wrong PSK or tampering */
#define LWHS_ERR_CRYPTO    -5   /* mbedTLS call failed */
#define LWHS_ERR_TAG       -6   /* GCM tag check failed: record tampered */
#define LWHS_ERR_REPLAY    -7   /* sequence number not last+1 */
#define LWHS_ERR_TOO_BIG   -8

/* ---- Key schedule output ---- */
typedef struct {
    uint8_t th1[LWHS_HASH_LEN];
    uint8_t th2[LWHS_HASH_LEN];
    uint8_t prk[LWHS_HASH_LEN];
    uint8_t k_sf[LWHS_HASH_LEN];
    uint8_t k_cf[LWHS_HASH_LEN];
    uint8_t mac_s[LWHS_MAC_LEN];
    uint8_t mac_c[LWHS_MAC_LEN];
    uint8_t k_c2s[LWHS_KEY_LEN];
    uint8_t iv_c2s[LWHS_IV_LEN];
    uint8_t k_s2c[LWHS_KEY_LEN];
    uint8_t iv_s2c[LWHS_IV_LEN];
} lwhs_keys_t;

/* ---- Session after a successful handshake ---- */
typedef struct {
    int      fd;
    int      is_client;
    uint32_t peer_id;
    uint8_t  tx_key[LWHS_KEY_LEN];
    uint8_t  tx_iv[LWHS_IV_LEN];
    uint8_t  rx_key[LWHS_KEY_LEN];
    uint8_t  rx_iv[LWHS_IV_LEN];
    uint64_t tx_seq;
    uint64_t rx_seq;   /* next expected */
} lwhs_session_t;

/* Server-side PSK lookup: copy the PSK for client_id into psk_out, return 0,
 * or return non-zero if the ID is unknown. */
typedef int (*lwhs_psk_lookup_fn)(uint32_t client_id, uint8_t psk_out[LWHS_PSK_LEN]);

/* ---- Crypto layer (lwhs_crypto.c) ---- */
int lwhs_x25519_public(const uint8_t priv[LWHS_PRIV_LEN], uint8_t pub[LWHS_PUB_LEN]);
int lwhs_x25519_shared(const uint8_t priv[LWHS_PRIV_LEN], const uint8_t peer_pub[LWHS_PUB_LEN],
                       uint8_t ss[LWHS_PUB_LEN]);
/* Full key schedule from the transcript. ch = 54 bytes, sh = 69 bytes
 * (the MAC part of sh is ignored when computing TH1). */
int lwhs_key_schedule(const uint8_t ss[32], const uint8_t psk[LWHS_PSK_LEN],
                      const uint8_t ch[LWHS_CH_LEN], const uint8_t sh[LWHS_SH_LEN],
                      lwhs_keys_t *k);
void lwhs_wipe(void *p, size_t n);

/* ---- Framing (lwhs_handshake.c) ---- */
int lwhs_send_frame(int fd, const uint8_t *buf, size_t len);
int lwhs_recv_frame(int fd, uint8_t *buf, size_t cap, size_t *out_len);

/* ---- Handshake (lwhs_handshake.c) ---- */
int lwhs_client_handshake(int fd, uint32_t my_id, uint32_t expected_server_id,
                          const uint8_t psk[LWHS_PSK_LEN], lwhs_session_t *s);
int lwhs_server_handshake(int fd, uint32_t my_id, lwhs_psk_lookup_fn lookup,
                          lwhs_session_t *s);

/* ---- Records (lwhs_record.c) ---- */
int lwhs_send(lwhs_session_t *s, const uint8_t *data, size_t len);
int lwhs_recv(lwhs_session_t *s, uint8_t *out, size_t cap, size_t *out_len);
void lwhs_close(lwhs_session_t *s);

/* ---- Benchmark counters (reset by the caller before each handshake) ---- */
extern volatile uint32_t lwhs_bytes_tx;
extern volatile uint32_t lwhs_bytes_rx;
extern volatile uint64_t lwhs_crypto_us;

const char *lwhs_strerror(int err);

#ifdef __cplusplus
}
#endif
#endif /* LWHS_H */
