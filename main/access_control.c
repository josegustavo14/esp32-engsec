#include "access_control.h"
#include "portal_config.h"
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <time.h>
#include <stdlib.h>
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esp_wifi_ap_get_sta_list.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "lwip/inet.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "mbedtls/platform_util.h"

static client_entry_t clients[MAX_CLIENTS];
static bool login_pending[MAX_CLIENTS];
static SemaphoreHandle_t lock;
static nvs_handle_t storage;
typedef struct {
    uint32_t version, count, head;
    dns_event_t events[MAX_DNS_EVENTS];
} dns_history_t;

static dns_history_t dns_history;
static bool dns_dirty;

static void dns_save_task(void *arg) {
    (void)arg;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(10000));
        ac_dns_flush();
    }
}

static uint32_t uptime(void) { return (uint32_t)(esp_timer_get_time()/1000000); }
static int64_t epoch(void) { time_t t=time(NULL); return t>1700000000 ? (int64_t)t : 0; }
static client_entry_t *find_locked(uint32_t ip) {
    for(int i=0;i<MAX_CLIENTS;i++) if(clients[i].ip==ip) return &clients[i];
    return NULL;
}
static client_entry_t *ensure_locked(uint32_t ip) {
    client_entry_t *c=find_locked(ip);
    if(c) return c;
    for(int i=0;i<MAX_CLIENTS;i++) if(!clients[i].ip) { c=&clients[i]; break; }
    if(!c) return NULL;
    memset(c,0,sizeof(*c)); c->ip=ip;c->first_uptime=uptime();c->first_epoch=epoch();
    return c;
}
void ac_init(void) {
    lock=xSemaphoreCreateMutex(); configASSERT(lock);
    esp_err_t err=nvs_flash_init_partition("lab_data");
    if(err==ESP_ERR_NVS_NO_FREE_PAGES || err==ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase_partition("lab_data"));
        err=nvs_flash_init_partition("lab_data");
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(nvs_open_from_partition("lab_data","router",NVS_READWRITE,&storage));
    size_t size=sizeof(clients);
    if(nvs_get_blob(storage,"clients",clients,&size)!=ESP_OK || size!=sizeof(clients)) memset(clients,0,sizeof(clients));
    bool changed=false;
    for(int i=0;i<MAX_CLIENTS;i++) {
        clients[i].approved=false;
        if(memcmp(clients[i].credential_meta,"MASKEDv1",8)) {
            memset(clients[i].credential_meta,0,sizeof(clients[i].credential_meta));
            memcpy(clients[i].credential_meta,"MASKEDv1",8);changed=true;
        }
    }
    if(changed){ESP_ERROR_CHECK(nvs_set_blob(storage,"clients",clients,sizeof(clients)));ESP_ERROR_CHECK(nvs_commit(storage));}
    size = sizeof(dns_history);
    bool history_valid = nvs_get_blob(storage, "dns_history", &dns_history, &size) == ESP_OK &&
        size == sizeof(dns_history) && dns_history.version == 1 &&
        dns_history.count <= MAX_DNS_EVENTS && dns_history.head < MAX_DNS_EVENTS;
    if (!history_valid) {
        memset(&dns_history, 0, sizeof(dns_history));
        dns_history.version = 1;
    }
    configASSERT(xTaskCreate(dns_save_task, "dns_save", 4096, NULL, 2, NULL) == pdPASS);

}
void ac_touch_client(uint32_t ip, const char *agent) {
    if (!ip) return;
    xSemaphoreTake(lock, portMAX_DELAY);
    client_entry_t *client = ensure_locked(ip);
    if (client && agent && *agent && !client->has_login) {
        strlcpy(client->user_agent, agent, sizeof(client->user_agent));
    }
    xSemaphoreGive(lock);
}
bool ac_is_approved(uint32_t ip) {
    xSemaphoreTake(lock,portMAX_DELAY);client_entry_t *c=find_locked(ip);bool ok=c&&c->approved;xSemaphoreGive(lock);return ok;
}
int ac_clients(client_entry_t *out,int max) {
    int n=0;xSemaphoreTake(lock,portMAX_DELAY);
    for(int i=0;i<MAX_CLIENTS && n<max;i++) if(clients[i].ip) out[n++]=clients[i];
    xSemaphoreGive(lock);return n;
}
bool ac_client(uint32_t ip,client_entry_t *out) {
    xSemaphoreTake(lock,portMAX_DELAY);client_entry_t *c=find_locked(ip);if(c)*out=*c;xSemaphoreGive(lock);return c!=NULL;
}
bool ac_login_begin(uint32_t ip,const char *email,unsigned password_length,const char *agent) {
    if(password_length<1 || password_length>64)return false;
    ac_touch_client(ip,agent);
    xSemaphoreTake(lock,portMAX_DELAY);client_entry_t *c=find_locked(ip);
    bool ok=false;
    if(c) {
        client_entry_t previous=*c;
        strlcpy(c->email,email,sizeof(c->email));
        if(agent&&*agent)strlcpy(c->user_agent,agent,sizeof(c->user_agent));
        memset(c->credential_meta,0,sizeof(c->credential_meta));
        memcpy(c->credential_meta,"MASKEDv1",8);c->credential_meta[8]=password_length;
        c->login_epoch=epoch();c->login_uptime=uptime();c->has_login=true;c->approved=false;
        ok=nvs_set_blob(storage,"clients",clients,sizeof(clients))==ESP_OK && nvs_commit(storage)==ESP_OK;
        if(ok)login_pending[c-clients]=true;else *c=previous;
    }
    xSemaphoreGive(lock);
    return ok;
}
bool ac_authorize(uint32_t ip) {
    xSemaphoreTake(lock,portMAX_DELAY);
    client_entry_t *c=find_locked(ip);
    bool ok=c && (c->approved || login_pending[c-clients]);
    if(ok){c->approved=true;login_pending[c-clients]=false;}
    xSemaphoreGive(lock);
    return ok;
}
int ac_login_state(uint32_t ip,unsigned *progress) {
    xSemaphoreTake(lock,portMAX_DELAY);
    client_entry_t *c=find_locked(ip);
    int state=c?(c->approved?2:(login_pending[c-clients]?1:0)):0;
    xSemaphoreGive(lock);
    *progress=state==2?100:0;return state;
}

void ac_dns_record(uint32_t ip, const char *domain, uint16_t query_type, int response_code, const char *email) {
    xSemaphoreTake(lock, portMAX_DELAY);
    unsigned index = (dns_history.head + dns_history.count) % MAX_DNS_EVENTS;
    if (dns_history.count == MAX_DNS_EVENTS) {
        dns_history.head = (dns_history.head + 1) % MAX_DNS_EVENTS;
    } else {
        dns_history.count++;
    }
    dns_event_t *event = &dns_history.events[index];
    memset(event, 0, sizeof(*event));
    event->ip = ip;
    event->uptime = uptime();
    event->epoch = epoch();
    event->query_type = query_type;
    event->response_code = response_code;
    strlcpy(event->domain, domain, sizeof(event->domain));
    strlcpy(event->email, email, sizeof(event->email));
    dns_dirty = true;
    xSemaphoreGive(lock);
}

static bool dns_flush_locked(void) {
    if (!dns_dirty) return true;
    bool saved = nvs_set_blob(storage, "dns_history", &dns_history, sizeof(dns_history)) == ESP_OK &&
        nvs_commit(storage) == ESP_OK;
    if (saved) dns_dirty = false;
    return saved;
}

bool ac_dns_flush(void) {
    xSemaphoreTake(lock, portMAX_DELAY);
    bool saved = dns_flush_locked();
    xSemaphoreGive(lock);
    return saved;
}

int ac_dns_events(dns_event_t *out, int capacity) {
    xSemaphoreTake(lock, portMAX_DELAY);
    if (!dns_flush_locked()) {
        xSemaphoreGive(lock);
        return -1;
    }
    int count = dns_history.count < capacity ? dns_history.count : capacity;
    for (int i = 0; i < count; i++) {
        unsigned index = (dns_history.head + dns_history.count - 1 - i) % MAX_DNS_EVENTS;
        out[i] = dns_history.events[index];
    }
    xSemaphoreGive(lock);
    return count;
}
