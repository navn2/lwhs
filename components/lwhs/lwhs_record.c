/*
 * lwhs_record.c - AES-128-GCM records after the handshake.
 *
 *   record = seq (8, big-endian) | length (2) | ciphertext (length) | tag (16)
 *   nonce  = iv XOR (00000000 || seq)       -> unique per record, never reused
 *   AAD    = seq || length                  -> header is authenticated too
 *
 * The receiver accepts only seq == last + 1 (blocks replay and reordering).
 */
#include <string.h>
#include "lwhs.h"
#include "mbedtls/gcm.h"

static void make_nonce(const uint8_t iv[LWHS_IV_LEN], uint64_t seq, uint8_t out[LWHS_IV_LEN])
{
    memcpy(out, iv, LWHS_IV_LEN);
    for (int i = 0; i < 8; i++)
        out[4 + i] ^= (uint8_t)(seq >> (56 - 8 * i));
}

static void put_hdr(uint8_t *p, uint64_t seq, uint16_t len)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(seq >> (56 - 8 * i));
    p[8] = (uint8_t)(len >> 8);
    p[9] = (uint8_t)len;
}

int lwhs_send(lwhs_session_t *s, const uint8_t *data, size_t len)
{
    uint8_t frame[LWHS_MAX_FRAME], nonce[LWHS_IV_LEN];
    mbedtls_gcm_context gcm;
    int ret;

    if (len > LWHS_MAX_PLAINTEXT) return LWHS_ERR_TOO_BIG;
    if (s->tx_seq == UINT64_MAX) return LWHS_ERR_REPLAY;   /* must re-handshake */

    put_hdr(frame, s->tx_seq, (uint16_t)len);
    make_nonce(s->tx_iv, s->tx_seq, nonce);

    mbedtls_gcm_init(&gcm);
    ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, s->tx_key, LWHS_KEY_LEN * 8);
    if (ret == 0)
        ret = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, len,
                                        nonce, LWHS_IV_LEN,
                                        frame, LWHS_REC_HDR_LEN,          /* AAD */
                                        data, frame + LWHS_REC_HDR_LEN,   /* in, out */
                                        LWHS_TAG_LEN, frame + LWHS_REC_HDR_LEN + len);
    mbedtls_gcm_free(&gcm);
    if (ret) return LWHS_ERR_CRYPTO;

    ret = lwhs_send_frame(s->fd, frame, LWHS_REC_HDR_LEN + len + LWHS_TAG_LEN);
    if (ret == 0) s->tx_seq++;
    return ret;
}

int lwhs_recv(lwhs_session_t *s, uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t frame[LWHS_MAX_FRAME], nonce[LWHS_IV_LEN];
    mbedtls_gcm_context gcm;
    size_t n, len;
    uint64_t seq = 0;
    int ret;

    if ((ret = lwhs_recv_frame(s->fd, frame, sizeof frame, &n))) return ret;
    if (n < LWHS_REC_HDR_LEN + LWHS_TAG_LEN) return LWHS_ERR_FORMAT;

    for (int i = 0; i < 8; i++) seq = (seq << 8) | frame[i];
    len = ((size_t)frame[8] << 8) | frame[9];
    if (n != LWHS_REC_HDR_LEN + len + LWHS_TAG_LEN) return LWHS_ERR_FORMAT;
    if (len > cap) return LWHS_ERR_TOO_BIG;
    if (seq != s->rx_seq) return LWHS_ERR_REPLAY;

    make_nonce(s->rx_iv, seq, nonce);
    mbedtls_gcm_init(&gcm);
    ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, s->rx_key, LWHS_KEY_LEN * 8);
    if (ret == 0)
        ret = mbedtls_gcm_auth_decrypt(&gcm, len, nonce, LWHS_IV_LEN,
                                       frame, LWHS_REC_HDR_LEN,
                                       frame + LWHS_REC_HDR_LEN + len, LWHS_TAG_LEN,
                                       frame + LWHS_REC_HDR_LEN, out);
    mbedtls_gcm_free(&gcm);
    if (ret == MBEDTLS_ERR_GCM_AUTH_FAILED) return LWHS_ERR_TAG;
    if (ret) return LWHS_ERR_CRYPTO;

    s->rx_seq++;
    *out_len = len;
    return LWHS_OK;
}

void lwhs_close(lwhs_session_t *s)
{
    lwhs_wipe(s, sizeof *s);
}
