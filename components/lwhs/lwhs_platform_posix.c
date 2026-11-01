/* Linux implementation of the platform hooks (used only for desktop testing). */
#include "lwhs_platform.h"
#include <sys/random.h>
#include <time.h>
#include <stdlib.h>

void lwhs_random(uint8_t *buf, size_t len)
{
    size_t done = 0;
    while (done < len) {
        ssize_t n = getrandom(buf + done, len - done, 0);
        if (n < 0) abort();
        done += (size_t)n;
    }
}

uint64_t lwhs_now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
}
