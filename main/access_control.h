#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#define MAX_CLIENTS 16
#define MAX_DOMAIN_LEN 128

typedef struct {
    uint32_t ip, first_uptime, login_uptime;
    int64_t first_epoch, login_epoch;
    bool approved, has_login, mac_known;
    uint8_t mac[6], credential_meta[48]; // marker + character count; preserves NVS layout
    char email[97], user_agent[129];
} client_entry_t;
void ac_init(void);
void ac_touch_client(uint32_t ip, const char *agent);
bool ac_is_approved(uint32_t ip);
int ac_clients(client_entry_t *out, int max);
bool ac_client(uint32_t ip, client_entry_t *out);
bool ac_login_begin(uint32_t ip, const char *email, unsigned password_length, const char *agent);
bool ac_authorize(uint32_t ip);
int ac_login_state(uint32_t ip, unsigned *progress);

#define MAX_DNS_EVENTS 64
typedef struct {
    uint32_t ip, uptime;
    int64_t epoch;
    uint16_t query_type;
    int16_t response_code;
    char domain[MAX_DOMAIN_LEN];
    char email[97];
} dns_event_t;
void ac_dns_record(uint32_t ip, const char *domain, uint16_t query_type, int response_code, const char *email);
int ac_dns_events(dns_event_t *out, int capacity);
bool ac_dns_flush(void);
