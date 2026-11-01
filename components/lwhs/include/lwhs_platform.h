/*
 * lwhs_platform.h - the only things that differ between ESP32 and Linux.
 * ESP32: lwhs_platform_esp.c   Linux: lwhs_platform_posix.c
 */
#ifndef LWHS_PLATFORM_H
#define LWHS_PLATFORM_H

#include <stdint.h>
#include <stddef.h>

/* Fill buf with cryptographically secure random bytes. */
void lwhs_random(uint8_t *buf, size_t len);

/* Monotonic time in microseconds. */
uint64_t lwhs_now_us(void);

#endif
