#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "esp_netif.h"
#include "lwip/lwip_napt.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"

#include "access_control.h"
#include "dns_proxy.h"
#include "portal_http.h"
#include "portal_config.h"
#include "wifi_secrets.h"
#include "esp_mac.h"
#include "dhcpserver/dhcpserver.h"
#include "esp_netif_sntp.h"
#include <time.h>
#include <stdlib.h>

static const char *TAG = "router_main";

// ================= CONFIGURACOES =================
// Rede de UPLINK (seu Wi-Fi real, com internet)
// Credenciais locais em wifi_secrets.h (ignorado pelo Git).

// Rede que os usuarios vao ver e entrar
#define LOCAL_SSID      "Minha-Rede-Protegida"
#define LOCAL_PASSWORD  ""   // vazio = rede aberta (login fica no portal HTTP)
#define LOCAL_IP        PORTAL_IP
#define LOCAL_GW        PORTAL_IP
#define LOCAL_NETMASK   "255.255.255.0"
// ===================================================

static EventGroupHandle_t wifi_event_group;
#define STA_CONNECTED_BIT BIT0

static void event_handler(void *arg, esp_event_base_t base, int32_t id, void *data) {
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        ESP_LOGW(TAG, "Desconectado do uplink, tentando reconectar...");
        esp_wifi_connect();
        xEventGroupClearBits(wifi_event_group, STA_CONNECTED_BIT);
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *event = (ip_event_got_ip_t *)data;
        ESP_LOGI(TAG, "Conectado ao uplink! IP: " IPSTR, IP2STR(&event->ip_info.ip));
        xEventGroupSetBits(wifi_event_group, STA_CONNECTED_BIT);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STACONNECTED) {
        wifi_event_ap_staconnected_t *event = (wifi_event_ap_staconnected_t *)data;
        ESP_LOGI(TAG, "Dispositivo conectou ao AP: " MACSTR, MAC2STR(event->mac));
    }
}

static esp_netif_t *wifi_init_softap(void) {
    esp_netif_t *ap_netif = esp_netif_create_default_wifi_ap();

    esp_netif_dhcps_stop(ap_netif);
    esp_netif_ip_info_t ip_info;
    inet_pton(AF_INET, LOCAL_IP, &ip_info.ip);
    inet_pton(AF_INET, LOCAL_GW, &ip_info.gw);
    inet_pton(AF_INET, LOCAL_NETMASK, &ip_info.netmask);
    esp_netif_set_ip_info(ap_netif, &ip_info);
    esp_netif_dns_info_t dns_info = {0};
    dns_info.ip.type = ESP_IPADDR_TYPE_V4;
    dns_info.ip.u_addr.ip4.addr = ip_info.ip.addr;
    dhcps_offer_t offer = OFFER_DNS;
    ESP_ERROR_CHECK(esp_netif_dhcps_option(ap_netif, ESP_NETIF_OP_SET,
        ESP_NETIF_DOMAIN_NAME_SERVER, &offer, sizeof(offer)));
    ESP_ERROR_CHECK(esp_netif_set_dns_info(ap_netif, ESP_NETIF_DNS_MAIN, &dns_info));
    ESP_ERROR_CHECK(esp_netif_dhcps_start(ap_netif));

    wifi_config_t ap_config = {
        .ap = {
            .ssid = LOCAL_SSID,
            .ssid_len = strlen(LOCAL_SSID),
            .channel = 1,
            .password = LOCAL_PASSWORD,
            .max_connection = 8,
            .authmode = strlen(LOCAL_PASSWORD) == 0 ? WIFI_AUTH_OPEN : WIFI_AUTH_WPA_WPA2_PSK,
        },
    };
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_config));
    return ap_netif;
}

static esp_netif_t *wifi_init_sta(void) {
    esp_netif_t *sta_netif = esp_netif_create_default_wifi_sta();

    wifi_config_t sta_config = {
        .sta = {
            .ssid = UPLINK_SSID,
            .password = UPLINK_PASSWORD,
        },
    };
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_config));
    return sta_netif;
}

void app_main(void) {
    esp_err_t nvs_result = nvs_flash_init();
    if (nvs_result == ESP_ERR_NVS_NO_FREE_PAGES || nvs_result == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        nvs_result = nvs_flash_init();
    }
    ESP_ERROR_CHECK(nvs_result);
    ESP_ERROR_CHECK(esp_netif_init());
    wifi_event_group = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &event_handler, NULL));

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    esp_netif_t *ap_netif = wifi_init_softap();
    wifi_init_sta();
    // Local services must be ready for the first probe, even without uplink.
    ac_init();
    dns_proxy_start(0x64400001UL);
    portal_http_start();
    ESP_ERROR_CHECK(esp_wifi_start());

    ESP_LOGI(TAG, "Aguardando conexao com o uplink (%s)...", UPLINK_SSID);
    xEventGroupWaitBits(wifi_event_group, STA_CONNECTED_BIT, pdFALSE, pdTRUE, portMAX_DELAY);

    // ---------------------------------------------------------
    // Habilita NAT (NAPT) na interface AP: tudo que entrar pelo
    // AP e nao for tratado localmente (DNS/portal) sai pela STA
    // para a internet de verdade.
    // ---------------------------------------------------------
    esp_netif_ip_info_t ap_ip_info;
    esp_netif_get_ip_info(ap_netif, &ap_ip_info);


    ESP_ERROR_CHECK(esp_netif_napt_enable(ap_netif));
    ESP_LOGI(TAG, "NAT habilitado na interface AP (%s)", LOCAL_IP);

    // ---------------------------------------------------------
    // Sobe controle de acesso, DNS proxy (loga/bloqueia dominios)
    // e o portal HTTP (login sem senha).
    // ---------------------------------------------------------
    esp_sntp_config_t time_config=ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
    ESP_ERROR_CHECK(esp_netif_sntp_init(&time_config));
    setenv("TZ","BRT3",1);tzset();


    ESP_LOGI(TAG, "Roteador pronto. Conecte-se a rede '%s'.", LOCAL_SSID);
}
