idf_component_register(
    SRCS "main.c" "dns_proxy.c" "portal_http.c" "access_control.c"
    INCLUDE_DIRS "."
    REQUIRES esp_wifi esp_netif esp_event nvs_flash esp_http_server lwip esp_timer esp_hw_support mbedtls json
)
