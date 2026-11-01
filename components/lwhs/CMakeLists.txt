# ESP-IDF component: the LWHS protocol. lwhs_platform_posix.c is for Linux tests only.
idf_component_register(
    SRCS "lwhs_crypto.c" "lwhs_handshake.c" "lwhs_record.c" "lwhs_platform_esp.c"
    INCLUDE_DIRS "include"
    REQUIRES mbedtls esp_timer esp_hw_support lwip)
