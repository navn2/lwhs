/*
 * tls_modes.c - the two TLS baselines, on the same sockets and the same
 * byte counters as our protocol so the comparison is fair.
 *
 *   tls_cert : TLS 1.2 ECDHE-ECDSA-AES128-GCM-SHA256, mutual certificate auth
 *   tls_psk  : TLS 1.2 ECDHE-PSK-AES128-CBC-SHA256 (mbedTLS has no ECDHE-PSK GCM suite for 1.2)
 *   tls13=1  : TLS 1.3 AES-128-GCM-SHA256 with ephemeral (cert) or psk_ephemeral (PSK)
 *
 * Key exchange is pinned to X25519 in every mode, same as our protocol.
 */
#include <string.h>
#include <errno.h>
#include "tls_modes.h"
#include "lwhs.h"            /* lwhs_bytes_tx / lwhs_bytes_rx counters */
#include "lwhs_platform.h"   /* lwhs_random */
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"
#include "mbedtls/debug.h"
#include "mbedtls/net_sockets.h"   /* MBEDTLS_ERR_NET_* codes */
#if defined(MBEDTLS_PSA_CRYPTO_C)
#include "psa/crypto.h"
#endif

#ifdef ESP_PLATFORM
#include "lwip/sockets.h"
#else
#include <sys/socket.h>
#endif

static mbedtls_ssl_config conf;
static mbedtls_x509_crt ca, own_cert;
static mbedtls_pk_context own_key;
static int g_is_server;

static const int SUITES_CERT_12[] = { MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 0 };
static const int SUITES_PSK_12[]  = { MBEDTLS_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256, 0 };
static const int SUITES_13[]      = { MBEDTLS_TLS1_3_AES_128_GCM_SHA256, 0 };
/* X25519 for the key exchange. SECP256R1 must stay in the list because
 * TLS 1.2 also checks the certificate's ECDSA key curve against it. */
static const uint16_t GROUPS[] = { MBEDTLS_SSL_IANA_TLS_GROUP_X25519,
                                   MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
                                   MBEDTLS_SSL_IANA_TLS_GROUP_NONE };

static int rng_cb(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    lwhs_random(out, len);
    return 0;
}

/* BIO callbacks: plain sockets + the shared byte counters */
static int bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    int fd = *(int *)ctx;
    int n = send(fd, buf, len, 0);
    if (n < 0) return (errno == EAGAIN || errno == EINTR) ? MBEDTLS_ERR_SSL_WANT_WRITE
                                                          : MBEDTLS_ERR_NET_SEND_FAILED;
    lwhs_bytes_tx += (uint32_t)n;
    return n;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    int fd = *(int *)ctx;
    int n = recv(fd, buf, len, 0);
    if (n == 0) return MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
    if (n < 0) return (errno == EAGAIN || errno == EINTR) ? MBEDTLS_ERR_SSL_WANT_READ
                                                          : MBEDTLS_ERR_NET_RECV_FAILED;
    lwhs_bytes_rx += (uint32_t)n;
    return n;
}

/* Server side PSK callback: accept exactly one identity */
static const uint8_t *g_psk; static size_t g_psk_len; static const char *g_psk_id;
static int psk_cb(void *p, mbedtls_ssl_context *ssl, const unsigned char *id, size_t id_len)
{
    (void)p;
    if (id_len != strlen(g_psk_id) || memcmp(id, g_psk_id, id_len) != 0) return -1;
    return mbedtls_ssl_set_hs_psk(ssl, g_psk, g_psk_len);
}

int tls_global_init(const tls_cfg_t *cfg)
{
    int ret;
#if defined(MBEDTLS_PSA_CRYPTO_C)
    psa_crypto_init();     /* required by TLS 1.3 in mbedTLS 3.x; harmless otherwise */
#endif
    g_is_server = cfg->is_server;
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&ca);
    mbedtls_x509_crt_init(&own_cert);
    mbedtls_pk_init(&own_key);

    ret = mbedtls_ssl_config_defaults(&conf,
            cfg->is_server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret) return ret;

    mbedtls_ssl_conf_rng(&conf, rng_cb, NULL);
    mbedtls_ssl_conf_groups(&conf, GROUPS);

    if (cfg->tls13) {
        mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
        mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
        mbedtls_ssl_conf_ciphersuites(&conf, SUITES_13);
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
        mbedtls_ssl_conf_tls13_key_exchange_modes(&conf,
            cfg->use_psk ? MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_EPHEMERAL
                         : MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL);
#endif
    } else {
        mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_ciphersuites(&conf, cfg->use_psk ? SUITES_PSK_12 : SUITES_CERT_12);
    }

    if (cfg->use_psk) {
        g_psk = cfg->psk; g_psk_len = cfg->psk_len; g_psk_id = cfg->psk_identity;
        if (cfg->is_server) {
            mbedtls_ssl_conf_psk_cb(&conf, psk_cb, NULL);
        } else {
            ret = mbedtls_ssl_conf_psk(&conf, cfg->psk, cfg->psk_len,
                                       (const unsigned char *)cfg->psk_identity,
                                       strlen(cfg->psk_identity));
            if (ret) return ret;
        }
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);  /* no certs in PSK mode */
    } else {
        /* +1: mbedTLS wants the length including the terminating NUL for PEM */
        ret = mbedtls_x509_crt_parse(&ca, (const unsigned char *)cfg->ca_pem, strlen(cfg->ca_pem) + 1);
        if (!ret) ret = mbedtls_x509_crt_parse(&own_cert, (const unsigned char *)cfg->own_cert_pem,
                                               strlen(cfg->own_cert_pem) + 1);
        if (!ret) ret = mbedtls_pk_parse_key(&own_key, (const unsigned char *)cfg->own_key_pem,
                                             strlen(cfg->own_key_pem) + 1, NULL, 0, rng_cb, NULL);
        if (ret) return ret;
        mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
        ret = mbedtls_ssl_conf_own_cert(&conf, &own_cert, &own_key);
        if (ret) return ret;
        /* Mutual authentication: both sides must present a valid certificate */
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    }
    return 0;
}

int tls_handshake(tls_conn_t *c, int fd)
{
    int ret;
    c->fd = fd;
    mbedtls_ssl_init(&c->ssl);
    if ((ret = mbedtls_ssl_setup(&c->ssl, &conf))) return ret;
    if (!g_is_server && (ret = mbedtls_ssl_set_hostname(&c->ssl, "lwhs-server"))) return ret;
    mbedtls_ssl_set_bio(&c->ssl, &c->fd, bio_send, bio_recv, NULL);
    do {
        ret = mbedtls_ssl_handshake(&c->ssl);
    } while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE);
    return ret;
}

int tls_write(tls_conn_t *c, const uint8_t *buf, size_t len)
{
    int ret;
    do { ret = mbedtls_ssl_write(&c->ssl, buf, len); }
    while (ret == MBEDTLS_ERR_SSL_WANT_WRITE || ret == MBEDTLS_ERR_SSL_WANT_READ);
    return ret;
}

int tls_read(tls_conn_t *c, uint8_t *buf, size_t cap)
{
    int ret;
    do { ret = mbedtls_ssl_read(&c->ssl, buf, cap); }
    while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
           || ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET
#endif
           );
    return ret;
}

void tls_conn_free(tls_conn_t *c)
{
    mbedtls_ssl_close_notify(&c->ssl);
    mbedtls_ssl_free(&c->ssl);
}

const char *tls_ciphersuite(tls_conn_t *c)
{
    return mbedtls_ssl_get_ciphersuite(&c->ssl);
}
