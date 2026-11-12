#include "portal_config.h"
#include "portal_http.h"
#include "access_control.h"
#include "portal_pages.h"
#include "admin_secrets.h"
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include "esp_http_server.h"
#include "esp_log.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"
#include "mbedtls/base64.h"
#include "mbedtls/platform_util.h"
#include "cJSON.h"

static uint32_t client_ip(httpd_req_t *req) {
    struct sockaddr_storage addr={0};socklen_t size=sizeof(addr);
    if(getpeername(httpd_req_to_sockfd(req),(struct sockaddr*)&addr,&size))return 0;
    if(addr.ss_family==AF_INET)return ntohl(((struct sockaddr_in*)&addr)->sin_addr.s_addr);
#if CONFIG_LWIP_IPV6
    if(addr.ss_family==AF_INET6){struct sockaddr_in6 *v6=(struct sockaddr_in6*)&addr;if(IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr)){uint32_t ip;memcpy(&ip,&v6->sin6_addr.s6_addr[12],4);return ntohl(ip);}}
#endif
    return 0;
}
static void ip_string(uint32_t ip,char out[16]){snprintf(out,16,"%u.%u.%u.%u",(unsigned)(ip>>24)&255,(unsigned)(ip>>16)&255,(unsigned)(ip>>8)&255,(unsigned)ip&255);}
static esp_err_t json_reply(httpd_req_t *req,cJSON *json) {
    char *text=cJSON_PrintUnformatted(json);cJSON_Delete(json);
    if(!text)return httpd_resp_send_err(req,HTTPD_500_INTERNAL_SERVER_ERROR,"Sem memória");
    httpd_resp_set_type(req,"application/json; charset=utf-8");httpd_resp_set_hdr(req,"Cache-Control","no-store");
    esp_err_t result=httpd_resp_sendstr(req,text);free(text);return result;
}
static esp_err_t message(httpd_req_t *req,const char *status,const char *msg) {
    httpd_resp_set_status(req,status);cJSON *json=cJSON_CreateObject();cJSON_AddStringToObject(json,"message",msg);return json_reply(req,json);
}
static bool admin_auth(httpd_req_t *req) {
    char header[192]={0},expected[192]="Basic ";size_t len=0;
    const char credentials[]="admin:" ADMIN_PASSWORD;
    mbedtls_base64_encode((unsigned char*)expected+6,sizeof(expected)-6,&len,(const unsigned char*)credentials,strlen(credentials));
    expected[6+len]=0;
    if(httpd_req_get_hdr_value_str(req,"Authorization",header,sizeof(header))==ESP_OK && strlen(header)==strlen(expected)) {
        unsigned difference=0;for(size_t i=0;i<strlen(expected);i++)difference|=(unsigned char)header[i]^(unsigned char)expected[i];
        if(!difference) {
            if(req->method==HTTP_POST && httpd_req_get_hdr_value_len(req,"Origin")) {
                char origin[192],host[128],allowed[160];
                if(httpd_req_get_hdr_value_str(req,"Origin",origin,sizeof(origin))!=ESP_OK || httpd_req_get_hdr_value_str(req,"Host",host,sizeof(host))!=ESP_OK)goto denied;
                snprintf(allowed,sizeof(allowed),"http://%s",host);
                if(strcmp(origin,allowed))goto denied;
            }
            return true;
        }
    }
denied:
    httpd_resp_set_status(req,"401 Unauthorized");httpd_resp_set_hdr(req,"WWW-Authenticate","Basic realm=\"ESP32 laboratorio\"");httpd_resp_sendstr(req,"Admin protegido.");return false;
}
static bool read_body(httpd_req_t *req,char *body,size_t capacity) {
    if(req->content_len<=0 || req->content_len>=(int)capacity)return false;
    int received=0;
    while(received<req->content_len) {
        int n=httpd_req_recv(req,body+received,req->content_len-received);
        if(n<=0)return false;
        received+=n;
    }
    body[received]=0;return true;
}
static int hex_digit(char c){return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1;}
static bool form_value(const char *body,const char *key,char *out,size_t size) {
    char raw[1024];if(httpd_query_key_value(body,key,raw,sizeof(raw))!=ESP_OK)return false;
    size_t j=0;
    for(size_t i=0;raw[i];i++) {
        unsigned char ch=raw[i];
        if(ch=='%'){if(!raw[i+1]||!raw[i+2])return false;int a=hex_digit(raw[++i]),b=hex_digit(raw[++i]);if(a<0||b<0)return false;ch=(a<<4)|b;}
        else if(ch=='+')ch=' ';
        if(ch==0 || j+1>=size)return false;
        out[j++]=ch;
    }
    out[j]=0;return true;
}
static bool email_valid(const char *email) {
    const char *at=strchr(email,'@');if(!at||at==email||!at[1]||strchr(at+1,'@')||!strchr(at+1,'.'))return false;
    for(const char *p=email;*p;p++)if(!isalnum((unsigned char)*p)&&!strchr("@._+-",*p))return false;
    return true;
}
static void note_request(httpd_req_t *req) {
    char agent[129]={0};httpd_req_get_hdr_value_str(req,"User-Agent",agent,sizeof(agent));
    ac_touch_client(client_ip(req),agent);
}
static bool redirect_rule(httpd_req_t *req) {
    uint32_t ip=client_ip(req);if(!ac_is_approved(ip))return false;
    char host[MAX_DOMAIN_LEN]={0},target[MAX_URL_LEN];
    if(httpd_req_get_hdr_value_str(req,"Host",host,sizeof(host))!=ESP_OK)return false;
    char *port=strchr(host,':');if(port)*port=0;
    if(!ac_redirect(host,target,sizeof(target)))return false;
    ac_log(ip,"redirect_http",host);
    httpd_resp_set_status(req,"302 Found");httpd_resp_set_hdr(req,"Location",target);httpd_resp_set_hdr(req,"Cache-Control","no-store");
    httpd_resp_sendstr(req,"Redirecionamento configurado no laboratório.");return true;
}
static esp_err_t root_get(httpd_req_t *req) {
    note_request(req);if(redirect_rule(req))return ESP_OK;
    ac_log(client_ip(req),"portal","Página de login");
    httpd_resp_set_type(req,"text/html; charset=utf-8");httpd_resp_set_hdr(req,"Cache-Control","no-store");
    return httpd_resp_sendstr(req,PORTAL_PAGE);
}
static esp_err_t login_post(httpd_req_t *req) {
    uint32_t ip=client_ip(req);if(!ip)return message(req,"400 Bad Request","IP não identificado");
    char body[512]={0},email[97]={0},length[4]={0},agent[129]={0};
    bool valid=read_body(req,body,sizeof(body)) && form_value(body,"email",email,sizeof(email)) && form_value(body,"password_length",length,sizeof(length));
    char rejected[2];bool raw_password=httpd_query_key_value(body,"password",rejected,sizeof(rejected))!=ESP_ERR_NOT_FOUND;
    mbedtls_platform_zeroize(body,sizeof(body));
    for(size_t i=0;length[i];i++)if(length[i]<'0'||length[i]>'9')valid=false;
    int count=atoi(length);
    if(!valid || raw_password || !email_valid(email) || count<1 || count>64)return message(req,"400 Bad Request","Atualize a página: envie e-mail de teste e apenas a quantidade de caracteres (1–64).");
    httpd_req_get_hdr_value_str(req,"User-Agent",agent,sizeof(agent));
    if(!ac_login_begin(ip,email,count,agent))return message(req,"503 Service Unavailable","Não foi possível salvar o registro na placa.");
    return message(req,"200 OK","Login registrado. Confirme a liberação na próxima página.");
}
static esp_err_t login_status(httpd_req_t *req) {
    unsigned progress=0;int state=ac_login_state(client_ip(req),&progress);
    cJSON *json=cJSON_CreateObject();cJSON_AddNumberToObject(json,"state",state);cJSON_AddNumberToObject(json,"progress",progress);return json_reply(req,json);
}
static esp_err_t access_get(httpd_req_t *req) {
    unsigned progress;int state=ac_login_state(client_ip(req),&progress);
    if(!state){httpd_resp_set_status(req,"302 Found");httpd_resp_set_hdr(req,"Location","/login");return httpd_resp_sendstr(req,"Faça o login de laboratório primeiro.");}
    httpd_resp_set_type(req,"text/html; charset=utf-8");
    httpd_resp_set_hdr(req,"Cache-Control","no-store");
    return httpd_resp_sendstr(req,ACCESS_PAGE);
}
static esp_err_t access_post(httpd_req_t *req) {
    // Only same-origin browser requests from the confirmation page may release access.
    char origin[128]={0},host[96]={0},expected[128];
    if(httpd_req_get_hdr_value_str(req,"Origin",origin,sizeof(origin))!=ESP_OK ||
       httpd_req_get_hdr_value_str(req,"Host",host,sizeof(host))!=ESP_OK)
        return message(req,"403 Forbidden","Abra a página de confirmação para liberar o acesso.");
    snprintf(expected,sizeof(expected),"http://%s",host);
    if(strcmp(origin,expected))return message(req,"403 Forbidden","Origem inválida.");
    if(!ac_authorize(client_ip(req)))return message(req,"403 Forbidden","Faça o login de laboratório primeiro.");
    return message(req,"200 OK","Acesso à rede liberado. Você pode fechar esta página.");
}
static cJSON *client_json(const client_entry_t *c,bool include_mask) {
    char ip[16],mac[18];ip_string(c->ip,ip);cJSON *j=cJSON_CreateObject();
    cJSON_AddStringToObject(j,"ip",ip);cJSON_AddStringToObject(j,"email",c->email);cJSON_AddStringToObject(j,"user_agent",c->user_agent);
    if(c->mac_known){snprintf(mac,sizeof(mac),"%02x:%02x:%02x:%02x:%02x:%02x",c->mac[0],c->mac[1],c->mac[2],c->mac[3],c->mac[4],c->mac[5]);cJSON_AddStringToObject(j,"mac",mac);}else cJSON_AddNullToObject(j,"mac");
    cJSON_AddBoolToObject(j,"approved",c->approved);cJSON_AddBoolToObject(j,"has_login",c->has_login);
    cJSON_AddNumberToObject(j,"first_epoch",c->first_epoch);cJSON_AddNumberToObject(j,"login_epoch",c->login_epoch);
    cJSON_AddNumberToObject(j,"first_uptime",c->first_uptime);cJSON_AddNumberToObject(j,"login_uptime",c->login_uptime);
    if(include_mask&&c->has_login) {
        unsigned count=!memcmp(c->credential_meta,"MASKEDv1",8)?c->credential_meta[8]:0;
        if(count>64)count=0;
        if(count){char mask[65];memset(mask,'*',count);mask[count]=0;cJSON_AddNumberToObject(j,"password_length",count);cJSON_AddStringToObject(j,"password_mask",mask);}
        else {cJSON_AddNullToObject(j,"password_length");cJSON_AddNullToObject(j,"password_mask");}
    }
    return j;
}
static esp_err_t admin_page(httpd_req_t *req){if(!admin_auth(req))return ESP_OK;httpd_resp_set_type(req,"text/html; charset=utf-8");httpd_resp_set_hdr(req,"Cache-Control","no-store");return httpd_resp_sendstr(req,ADMIN_PAGE);}
static esp_err_t clients_get(httpd_req_t *req) {
    if(!admin_auth(req))return ESP_OK;
    static client_entry_t snapshot[MAX_CLIENTS];int count=ac_clients(snapshot,MAX_CLIENTS);
    cJSON *array=cJSON_CreateArray();for(int i=0;i<count;i++)cJSON_AddItemToArray(array,client_json(&snapshot[i],false));return json_reply(req,array);
}
static esp_err_t client_get(httpd_req_t *req) {
    if(!admin_auth(req))return ESP_OK;
    char query[64],text[16];struct in_addr address;
    if(httpd_req_get_url_query_str(req,query,sizeof(query))!=ESP_OK||!form_value(query,"ip",text,sizeof(text))||inet_pton(AF_INET,text,&address)!=1)return message(req,"400 Bad Request","IP inválido");
    uint32_t ip=ntohl(address.s_addr);client_entry_t c;
    if(!ac_client(ip,&c))return message(req,"404 Not Found","IP não encontrado");
    cJSON *object=client_json(&c,true),*array=cJSON_AddArrayToObject(object,"logs");
    static access_log_entry_t entries[MAX_LOG_ENTRIES];int count=ac_logs(ip,entries,MAX_LOG_ENTRIES);
    for(int i=count-1;i>=0;i--){cJSON *item=cJSON_CreateObject();cJSON_AddNumberToObject(item,"epoch",entries[i].epoch);cJSON_AddNumberToObject(item,"uptime",entries[i].uptime);cJSON_AddStringToObject(item,"event",entries[i].event);cJSON_AddStringToObject(item,"detail",entries[i].detail);cJSON_AddItemToArray(array,item);}
    return json_reply(req,object);
}
static esp_err_t rules_get(httpd_req_t *req) {
    if(!admin_auth(req))return ESP_OK;
    static redirect_rule_t snapshot[MAX_RULES];int count=ac_rules(snapshot,MAX_RULES);cJSON *array=cJSON_CreateArray();
    for(int i=0;i<count;i++){cJSON *item=cJSON_CreateObject();cJSON_AddStringToObject(item,"domain",snapshot[i].domain);cJSON_AddStringToObject(item,"target",snapshot[i].target);cJSON_AddItemToArray(array,item);}return json_reply(req,array);
}
static esp_err_t rules_post(httpd_req_t *req) {
    if(!admin_auth(req))return ESP_OK;
    char body[1280]={0},domain[MAX_DOMAIN_LEN]={0},target[MAX_URL_LEN]={0};
    if(!read_body(req,body,sizeof(body))||!form_value(body,"domain",domain,sizeof(domain)))return message(req,"400 Bad Request","Domínio inválido");
    bool remove=strstr(req->uri,"/delete")!=NULL;
    bool ok=remove?ac_rule_remove(domain):(form_value(body,"target",target,sizeof(target))&&ac_rule_set(domain,target));
    if(!ok)return message(req,"400 Bad Request","Não foi possível salvar. Use domínio sem protocolo e destino http:// ou https:// diferente da origem.");
    return message(req,"200 OK",remove?"Regra removida.":"Redirecionamento salvo.");
}
static esp_err_t clear_post(httpd_req_t *req){if(!admin_auth(req))return ESP_OK;ac_clear_logs();return message(req,"200 OK","Eventos de navegação apagados. Os logins permanecem salvos.");}
static esp_err_t not_found(httpd_req_t *req,httpd_err_code_t code) {
    (void)code;
    note_request(req);
    char host[96]={0}, probe[160];
    httpd_req_get_hdr_value_str(req,"Host",host,sizeof(host));
    snprintf(probe,sizeof(probe),"%.80s %.70s",host,req->uri);
    ac_log(client_ip(req),"http_probe",probe);
    if(!strncmp(req->uri,"/admin",6)||!strncmp(req->uri,"/authorize",10))return httpd_resp_send_err(req,HTTPD_404_NOT_FOUND,"Endpoint removido ou inexistente");
    if(redirect_rule(req))return ESP_OK;
    if(ac_is_approved(client_ip(req))&&(strstr(req->uri,"generate_204")||strstr(req->uri,"gen_204"))){httpd_resp_set_status(req,"204 No Content");return httpd_resp_send(req,NULL,0);}
    httpd_resp_set_status(req,"302 Found");httpd_resp_set_hdr(req,"Location",PORTAL_URL);httpd_resp_set_hdr(req,"Cache-Control","no-store");return httpd_resp_sendstr(req,"Abra o portal de laboratório.");
}
void portal_http_start(void) {
    httpd_config_t config=HTTPD_DEFAULT_CONFIG();config.max_uri_handlers=16;config.stack_size=8192;config.lru_purge_enable=true;
    httpd_handle_t server=NULL;ESP_ERROR_CHECK(httpd_start(&server,&config));
    const httpd_uri_t routes[]={
        {.uri="/",.method=HTTP_GET,.handler=root_get},
        {.uri="/login",.method=HTTP_GET,.handler=root_get},
        {.uri="/login",.method=HTTP_POST,.handler=login_post},
        {.uri="/login/status",.method=HTTP_GET,.handler=login_status},
        {.uri="/access",.method=HTTP_GET,.handler=access_get},
        {.uri="/access",.method=HTTP_POST,.handler=access_post},
        {.uri="/admin",.method=HTTP_GET,.handler=admin_page},
        {.uri="/admin/logs",.method=HTTP_GET,.handler=admin_page},
        {.uri="/admin/redirects",.method=HTTP_GET,.handler=admin_page},
        {.uri="/admin/api/clients",.method=HTTP_GET,.handler=clients_get},
        {.uri="/admin/api/client",.method=HTTP_GET,.handler=client_get},
        {.uri="/admin/api/redirects",.method=HTTP_GET,.handler=rules_get},
        {.uri="/admin/api/redirects",.method=HTTP_POST,.handler=rules_post},
        {.uri="/admin/api/redirects/delete",.method=HTTP_POST,.handler=rules_post},
        {.uri="/admin/api/logs/clear",.method=HTTP_POST,.handler=clear_post},
    };
    for(size_t i=0;i<sizeof(routes)/sizeof(routes[0]);i++)ESP_ERROR_CHECK(httpd_register_uri_handler(server,&routes[i]));
    ESP_ERROR_CHECK(httpd_register_err_handler(server,HTTPD_404_NOT_FOUND,not_found));
    ESP_LOGI("portal_http","Portal e admin ativos");
}
