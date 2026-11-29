idf_component_register(SRCS "canary.c"
                       PRIV_REQUIRES app_update esp_partition spi_flash esp_wifi esp_netif
                                     esp_event esp_http_server mbedtls esp_eth esp_driver_gpio
                                     esp_timer esp_http_client)
