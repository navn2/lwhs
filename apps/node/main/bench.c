/* bench.c - per-handshake measurements, printed as CSV lines on the serial port.
 * Every CSV line starts with "CSV," so python/serial_log.py can pick them out. */
#include <stdio.h>
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "lwhs.h"
#include "bench.h"

static uint64_t t0;
static uint32_t free_before;

void bench_begin(void)
{
    lwhs_bytes_tx = 0;
    lwhs_bytes_rx = 0;
    lwhs_crypto_us = 0;
    free_before = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    /* From here on, "minimum free" tracks the lowest point of THIS handshake only */
    heap_caps_monitor_local_minimum_free_size_start();
    t0 = (uint64_t)esp_timer_get_time();
}

void bench_end(bench_rec_t *r)
{
    r->hs_us = (uint64_t)esp_timer_get_time() - t0;
    uint32_t min_free = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
    heap_caps_monitor_local_minimum_free_size_stop();
    r->heap_bytes = free_before > min_free ? free_before - min_free : 0;
    r->crypto_us = lwhs_crypto_us;
    r->tx = lwhs_bytes_tx;
    r->rx = lwhs_bytes_rx;
}

void bench_print_header(void)
{
    printf("CSV,mode,run,ok,hs_us,crypto_us,rtt_us,heap_bytes,tx_bytes,rx_bytes,msgs_ok,msgs\n");
}

void bench_print_row(const char *mode, int run, int ok, uint32_t rtt_us,
                     const bench_rec_t *r, int msgs_ok, int msgs)
{
    printf("CSV,%s,%d,%d,%llu,%llu,%u,%u,%u,%u,%d,%d\n", mode, run, ok,
           (unsigned long long)r->hs_us, (unsigned long long)r->crypto_us,
           (unsigned)rtt_us, (unsigned)r->heap_bytes, (unsigned)r->tx, (unsigned)r->rx,
           msgs_ok, msgs);
}
