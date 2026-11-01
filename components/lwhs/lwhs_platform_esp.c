/* ESP32 implementation of the platform hooks. */
#include "lwhs_platform.h"
#include "esp_random.h"
#include "esp_timer.h"

void lwhs_random(uint8_t *buf, size_t len)
{
    /* Hardware RNG. It is only truly random while Wi-Fi or Bluetooth is
     * running, which is always the case when we handshake. */
    esp_fill_random(buf, len);
}

uint64_t lwhs_now_us(void)
{
    return (uint64_t)esp_timer_get_time();
}
