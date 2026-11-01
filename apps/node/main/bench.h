#pragma once
#include <stdint.h>

typedef struct {
    uint64_t hs_us;       /* wall-clock handshake time */
    uint64_t crypto_us;   /* time inside our crypto calls (ours mode only, else 0) */
    uint32_t heap_bytes;  /* peak extra heap used during the handshake */
    uint32_t tx, rx;      /* bytes on the wire during the handshake */
} bench_rec_t;

void bench_begin(void);
void bench_end(bench_rec_t *r);
void bench_print_header(void);
void bench_print_row(const char *mode, int run, int ok, uint32_t rtt_us,
                     const bench_rec_t *r, int msgs_ok, int msgs);
