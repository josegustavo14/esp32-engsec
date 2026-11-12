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
static redirect_rule_t rules[MAX_RULES];
static access_log_entry_t logs[MAX_CLIENTS][MAX_LOG_ENTRIES];
static unsigned log_count[MAX_CLIENTS], log_head[MAX_CLIENTS];
static uint32_t mac_probe[MAX_CLIENTS];
static bool login_pending[MAX_CLIENTS];
static SemaphoreHandle_t lock;
static nvs_handle_t storage;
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
    size=sizeof(rules);
    if(nvs_get_blob(storage,"redirects",rules,&size)!=ESP_OK || size!=sizeof(rules)) memset(rules,0,sizeof(rules));
    bool changed=false;
    for(int i=0;i<MAX_CLIENTS;i++) {
        clients[i].approved=false;
        if(memcmp(clients[i].credential_meta,"MASKEDv1",8)) {
            memset(clients[i].credential_meta,0,sizeof(clients[i].credential_meta));
            memcpy(clients[i].credential_meta,"MASKEDv1",8);changed=true;
        }
    }
    if(changed){ESP_ERROR_CHECK(nvs_set_blob(storage,"clients",clients,sizeof(clients)));ESP_ERROR_CHECK(nvs_commit(storage));}
}
void ac_touch_client(uint32_t ip,const char *agent) {
    if(!ip) return;
    xSemaphoreTake(lock,portMAX_DELAY);
    client_entry_t *c=ensure_locked(ip);
    bool inspect=false;
    if(c) {
        unsigned index=(unsigned)(c-clients);
        if(agent && *agent && !c->has_login)strlcpy(c->user_agent,agent,sizeof(c->user_agent));
        if((ip & 0xffffff00UL)==PORTAL_SUBNET_HOST &&
           (!mac_probe[index] || uptime()-mac_probe[index]>=15)) {
            inspect=true;mac_probe[index]=uptime()?uptime():1;
        }
    }
    xSemaphoreGive(lock);
    if(!inspect)return;
    uint8_t mac[6]={0};bool known=false;
    wifi_sta_list_t wifi={0};wifi_sta_mac_ip_list_t ips={0};
    if(esp_wifi_ap_get_sta_list(&wifi)==ESP_OK && esp_wifi_ap_get_sta_list_with_ip(&wifi,&ips)==ESP_OK) {
        for(int i=0;i<ips.num;i++)if(ntohl(ips.sta[i].ip.addr)==ip){memcpy(mac,ips.sta[i].mac,6);known=true;break;}
    }
    if(!known)return;
    xSemaphoreTake(lock,portMAX_DELAY);c=find_locked(ip);
    if(c){if(c->mac_known && memcmp(c->mac,mac,6)){c->approved=false;login_pending[c-clients]=false;}memcpy(c->mac,mac,6);c->mac_known=true;}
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
void ac_log(uint32_t ip,const char *event,const char *detail) {
    xSemaphoreTake(lock,portMAX_DELAY);client_entry_t *c=ensure_locked(ip);
    if(c) {
        unsigned group=(unsigned)(c-clients);
        unsigned i=(log_head[group]+log_count[group])%MAX_LOG_ENTRIES;
        if(log_count[group]==MAX_LOG_ENTRIES){i=log_head[group];log_head[group]=(log_head[group]+1)%MAX_LOG_ENTRIES;}else log_count[group]++;
        access_log_entry_t *entry=&logs[group][i];
        entry->ip=ip;entry->uptime=uptime();entry->epoch=epoch();
        strlcpy(entry->event,event,sizeof(entry->event));strlcpy(entry->detail,detail,sizeof(entry->detail));
    }
    xSemaphoreGive(lock);
}
int ac_logs(uint32_t ip,access_log_entry_t *out,int max) {
    int n=0;xSemaphoreTake(lock,portMAX_DELAY);client_entry_t *c=find_locked(ip);
    if(c){unsigned group=(unsigned)(c-clients);for(unsigned j=0;j<log_count[group] && n<max;j++){unsigned i=(log_head[group]+j)%MAX_LOG_ENTRIES;out[n++]=logs[group][i];}}
    xSemaphoreGive(lock);return n;
}
void ac_clear_logs(void){xSemaphoreTake(lock,portMAX_DELAY);memset(log_count,0,sizeof(log_count));memset(log_head,0,sizeof(log_head));xSemaphoreGive(lock);}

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
    if(ok)ac_log(ip,"login","Login registrado; aguardando botão de liberação");
    return ok;
}
bool ac_authorize(uint32_t ip) {
    xSemaphoreTake(lock,portMAX_DELAY);
    client_entry_t *c=find_locked(ip);
    bool ok=c && (c->approved || login_pending[c-clients]);
    if(ok){c->approved=true;login_pending[c-clients]=false;}
    xSemaphoreGive(lock);
    if(ok)ac_log(ip,"acesso_liberado","Botão de liberação acionado");
    return ok;
}
int ac_login_state(uint32_t ip,unsigned *progress) {
    xSemaphoreTake(lock,portMAX_DELAY);
    client_entry_t *c=find_locked(ip);
    int state=c?(c->approved?2:(login_pending[c-clients]?1:0)):0;
    xSemaphoreGive(lock);
    *progress=state==2?100:0;return state;
}
static bool domain_valid(const char *domain) {
    size_t n=strlen(domain);if(!n||n>=MAX_DOMAIN_LEN||domain[0]=='.'||domain[n-1]=='.')return false;
    for(size_t i=0;i<n;i++)if(!isalnum((unsigned char)domain[i])&&domain[i]!='-'&&domain[i]!='.')return false;
    return true;
}
static void normalize(char *domain){for(char *p=domain;*p;p++)*p=tolower((unsigned char)*p);}
bool ac_redirect(const char *domain,char *target,size_t size) {
    bool found=false;xSemaphoreTake(lock,portMAX_DELAY);
    for(int i=0;i<MAX_RULES;i++)if(rules[i].domain[0]&&!strcasecmp(domain,rules[i].domain)){strlcpy(target,rules[i].target,size);found=true;break;}
    xSemaphoreGive(lock);return found;
}
bool ac_rule_set(const char *domain,const char *target) {
    if(!domain_valid(domain) || strlen(target)>=MAX_URL_LEN)return false;
    const char *authority=!strncmp(target,"http://",7)?target+7:!strncmp(target,"https://",8)?target+8:NULL;
    if(!authority || !*authority)return false;
    for(const char *p=target;*p;p++)if((unsigned char)*p<33 || (unsigned char)*p>126 || *p=='\\')return false;
    size_t hostlen=strcspn(authority,"/:?#");
    if(!hostlen || memchr(authority,'@',strcspn(authority,"/?#")))return false;
    if(strlen(domain)==hostlen && !strncasecmp(domain,authority,hostlen))return false;
    xSemaphoreTake(lock,portMAX_DELAY);int index=-1;
    for(int i=0;i<MAX_RULES;i++)if(!strcasecmp(domain,rules[i].domain)){index=i;break;}
    if(index<0)for(int i=0;i<MAX_RULES;i++)if(!rules[i].domain[0]){index=i;break;}
    bool ok=index>=0;
    if(ok) {
        redirect_rule_t previous=rules[index];
        strlcpy(rules[index].domain,domain,sizeof(rules[index].domain));normalize(rules[index].domain);
        strlcpy(rules[index].target,target,sizeof(rules[index].target));
        ok=nvs_set_blob(storage,"redirects",rules,sizeof(rules))==ESP_OK && nvs_commit(storage)==ESP_OK;
        if(!ok)rules[index]=previous;
    }
    xSemaphoreGive(lock);return ok;
}
bool ac_rule_remove(const char *domain) {
    bool ok=false;xSemaphoreTake(lock,portMAX_DELAY);
    for(int i=0;i<MAX_RULES;i++)if(!strcasecmp(domain,rules[i].domain)) {
        redirect_rule_t previous=rules[i];memset(&rules[i],0,sizeof(rules[i]));
        ok=nvs_set_blob(storage,"redirects",rules,sizeof(rules))==ESP_OK && nvs_commit(storage)==ESP_OK;
        if(!ok)rules[i]=previous;
        break;
    }
    xSemaphoreGive(lock);return ok;
}
int ac_rules(redirect_rule_t *out,int max) {
    int n=0;xSemaphoreTake(lock,portMAX_DELAY);
    for(int i=0;i<MAX_RULES&&n<max;i++)if(rules[i].domain[0])out[n++]=rules[i];
    xSemaphoreGive(lock);return n;
}
