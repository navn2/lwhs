/* tls_modes.h - standard mbedTLS TLS, used as the comparison baseline. */
#ifndef TLS_MODES_H
#define TLS_MODES_H

#include <stdint.h>
#include <stddef.h>
#include "mbedtls/ssl.h"

typedef struct {
    mbedtls_ssl_context ssl;
    int fd;
} tls_conn_t;

typedef struct {
    int is_server;
    int use_psk;          /* 0 = certificates (tls_cert), 1 = PSK + ECDHE (tls_psk) */
    int tls13;            /* 0 = TLS 1.2 (default), 1 = TLS 1.3 */
    /* certificate mode: PEM strings, NUL-terminated */
    const char *ca_pem, *own_cert_pem, *own_key_pem;
    /* PSK mode */
    const uint8_t *psk; size_t psk_len; const char *psk_identity;
} tls_cfg_t;

int  tls_global_init(const tls_cfg_t *cfg);    /* once at boot */
int  tls_handshake(tls_conn_t *c, int fd);     /* client or server, per cfg */
int  tls_write(tls_conn_t *c, const uint8_t *buf, size_t len);
int  tls_read(tls_conn_t *c, uint8_t *buf, size_t cap);   /* returns bytes read, <=0 on end/error */
void tls_conn_free(tls_conn_t *c);
const char *tls_ciphersuite(tls_conn_t *c);

#endif
