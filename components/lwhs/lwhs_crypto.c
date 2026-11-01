/*
 * lwhs_crypto.c - X25519 + key schedule, using mbedTLS 3.x legacy APIs.
 *
 * Every function here is checked against python/lwhs_ref.py test vectors.
 */
#include <string.h>
#include "lwhs.h"
#include "lwhs_platform.h"

#include "mbedtls/ecp.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/md.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/sha256.h"
#include "mbedtls/platform_util.h"

volatile uint64_t lwhs_crypto_us = 0;

void lwhs_wipe(void *p, size_t n)
{
    mbedtls_platform_zeroize(p, n);   /* a memset the compiler can't optimise away */
}

/* mbedTLS wants an RNG callback for blinding; route it to the platform RNG. */
static int rng_cb(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    lwhs_random(out, len);
    return 0;
}

/* Load a raw 32-byte X25519 private key (clamped by mbedtls_ecp_read_key). */
static int load_priv(mbedtls_ecp_keypair *kp, const uint8_t priv[LWHS_PRIV_LEN])
{
    return mbedtls_ecp_read_key(MBEDTLS_ECP_DP_CURVE25519, kp, priv, LWHS_PRIV_LEN);
}

int lwhs_x25519_public(const uint8_t priv[LWHS_PRIV_LEN], uint8_t pub[LWHS_PUB_LEN])
{
    uint64_t t0 = lwhs_now_us();
    mbedtls_ecp_keypair kp;
    mbedtls_ecp_point Q;
    size_t olen = 0;
    int ret;

    mbedtls_ecp_keypair_init(&kp);
    mbedtls_ecp_point_init(&Q);

    ret = load_priv(&kp, priv);
    if (ret == 0) ret = mbedtls_ecp_mul(&kp.MBEDTLS_PRIVATE(grp), &Q, &kp.MBEDTLS_PRIVATE(d),
                                        &kp.MBEDTLS_PRIVATE(grp).G, rng_cb, NULL);
    if (ret == 0) ret = mbedtls_ecp_point_write_binary(&kp.MBEDTLS_PRIVATE(grp), &Q,
                                                       MBEDTLS_ECP_PF_UNCOMPRESSED,
                                                       &olen, pub, LWHS_PUB_LEN);
    if (ret == 0 && olen != LWHS_PUB_LEN) ret = -1;

    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_keypair_free(&kp);
    lwhs_crypto_us += lwhs_now_us() - t0;
    return ret == 0 ? LWHS_OK : LWHS_ERR_CRYPTO;
}

int lwhs_x25519_shared(const uint8_t priv[LWHS_PRIV_LEN], const uint8_t peer_pub[LWHS_PUB_LEN],
                       uint8_t ss[LWHS_PUB_LEN])
{
    uint64_t t0 = lwhs_now_us();
    mbedtls_ecp_keypair kp;
    mbedtls_ecp_point Qp;
    mbedtls_mpi z;
    int ret;

    mbedtls_ecp_keypair_init(&kp);
    mbedtls_ecp_point_init(&Qp);
    mbedtls_mpi_init(&z);

    ret = load_priv(&kp, priv);
    if (ret == 0) ret = mbedtls_ecp_point_read_binary(&kp.MBEDTLS_PRIVATE(grp), &Qp,
                                                      peer_pub, LWHS_PUB_LEN);
    if (ret == 0) ret = mbedtls_ecdh_compute_shared(&kp.MBEDTLS_PRIVATE(grp), &z, &Qp,
                                                    &kp.MBEDTLS_PRIVATE(d), rng_cb, NULL);
    /* X25519 output is little-endian (RFC 7748). */
    if (ret == 0) ret = mbedtls_mpi_write_binary_le(&z, ss, LWHS_PUB_LEN);

    if (ret == 0) {
        /* Reject the all-zero secret that low-order peer keys produce. */
        uint8_t acc = 0;
        for (int i = 0; i < LWHS_PUB_LEN; i++) acc |= ss[i];
        if (acc == 0) ret = -1;
    }

    mbedtls_mpi_free(&z);
    mbedtls_ecp_point_free(&Qp);
    mbedtls_ecp_keypair_free(&kp);
    lwhs_crypto_us += lwhs_now_us() - t0;
    return ret == 0 ? LWHS_OK : LWHS_ERR_CRYPTO;
}

/* HKDF-Expand(prk, label || th, out_len) */
static int expand(const uint8_t prk[32], const char *label, const uint8_t th[32],
                  uint8_t *out, size_t out_len)
{
    uint8_t info[32 + LWHS_HASH_LEN];
    size_t ll = strlen(label);
    memcpy(info, label, ll);
    memcpy(info + ll, th, LWHS_HASH_LEN);
    return mbedtls_hkdf_expand(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                               prk, 32, info, ll + LWHS_HASH_LEN, out, out_len);
}

static int mac16(const uint8_t key[32], const uint8_t th[32], uint8_t out[LWHS_MAC_LEN])
{
    uint8_t full[32];
    int ret = mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                              key, 32, th, LWHS_HASH_LEN, full);
    memcpy(out, full, LWHS_MAC_LEN);
    lwhs_wipe(full, sizeof full);
    return ret;
}

int lwhs_key_schedule(const uint8_t ss[32], const uint8_t psk[LWHS_PSK_LEN],
                      const uint8_t ch[LWHS_CH_LEN], const uint8_t sh[LWHS_SH_LEN],
                      lwhs_keys_t *k)
{
    uint64_t t0 = lwhs_now_us();
    uint8_t transcript[LWHS_CH_LEN + LWHS_SH_LEN];
    uint8_t okm[LWHS_KEY_LEN + LWHS_IV_LEN];
    int ret;

    memcpy(transcript, ch, LWHS_CH_LEN);
    memcpy(transcript + LWHS_CH_LEN, sh, LWHS_SH_LEN);

    /* TH1 = SHA-256(CH || SH without its MAC), TH2 = SHA-256(CH || SH) */
    ret = mbedtls_sha256(transcript, LWHS_CH_LEN + LWHS_SH_BODY_LEN, k->th1, 0);
    if (ret == 0) ret = mbedtls_sha256(transcript, sizeof transcript, k->th2, 0);

    /* PRK = HKDF-Extract(salt = PSK, ikm = ss) */
    if (ret == 0) ret = mbedtls_hkdf_extract(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                                             psk, LWHS_PSK_LEN, ss, 32, k->prk);

    if (ret == 0) ret = expand(k->prk, "lwhs s fin", k->th1, k->k_sf, 32);
    if (ret == 0) ret = expand(k->prk, "lwhs c fin", k->th1, k->k_cf, 32);
    if (ret == 0) ret = mac16(k->k_sf, k->th1, k->mac_s);
    if (ret == 0) ret = mac16(k->k_cf, k->th2, k->mac_c);

    if (ret == 0) ret = expand(k->prk, "lwhs c2s", k->th2, okm, sizeof okm);
    if (ret == 0) {
        memcpy(k->k_c2s, okm, LWHS_KEY_LEN);
        memcpy(k->iv_c2s, okm + LWHS_KEY_LEN, LWHS_IV_LEN);
        ret = expand(k->prk, "lwhs s2c", k->th2, okm, sizeof okm);
    }
    if (ret == 0) {
        memcpy(k->k_s2c, okm, LWHS_KEY_LEN);
        memcpy(k->iv_s2c, okm + LWHS_KEY_LEN, LWHS_IV_LEN);
    }

    lwhs_wipe(okm, sizeof okm);
    lwhs_crypto_us += lwhs_now_us() - t0;
    return ret == 0 ? LWHS_OK : LWHS_ERR_CRYPTO;
}

const char *lwhs_strerror(int err)
{
    switch (err) {
    case LWHS_OK:             return "ok";
    case LWHS_ERR_IO:         return "socket closed or failed";
    case LWHS_ERR_FORMAT:     return "bad message format";
    case LWHS_ERR_UNKNOWN_ID: return "unknown or unexpected peer ID";
    case LWHS_ERR_MAC:        return "Finished MAC mismatch (wrong PSK or tampering)";
    case LWHS_ERR_CRYPTO:     return "crypto library error";
    case LWHS_ERR_TAG:        return "GCM tag failure (record tampered)";
    case LWHS_ERR_REPLAY:     return "replayed or out-of-order record";
    case LWHS_ERR_TOO_BIG:    return "message too large";
    default:                  return "unknown error";
    }
}
