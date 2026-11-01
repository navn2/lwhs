#pragma once
/* Connect to the Wi-Fi in menuconfig and block until we have an IP.
 * Power save is switched off so radio sleep doesn't add latency. */
void wifi_connect_blocking(void);
