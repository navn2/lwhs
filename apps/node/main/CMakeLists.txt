idf_component_register(
    SRCS "main.c" "wifi.c" "bench.c" "tls_modes.c" "../../../tests/test_vectors.c"
    INCLUDE_DIRS "."
    REQUIRES lwhs mbedtls esp_wifi esp_netif esp_event nvs_flash esp_timer lwip heap
    EMBED_TXTFILES "certs/ca.crt"
                   "certs/server.crt" "certs/server.key"
                   "certs/client.crt" "certs/client.key")
