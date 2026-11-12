#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#define MAX_CLIENTS 16
#define MAX_RULES 16
#define MAX_DOMAIN_LEN 128
#define MAX_URL_LEN 256
#define MAX_LOG_ENTRIES 32

typedef struct {
    uint32_t ip, first_uptime, login_uptime;
    int64_t first_epoch, login_epoch;
    bool approved, has_login, mac_known;
    uint8_t mac[6], credential_meta[48]; // marker + character count; preserves NVS layout
    char email[97], user_agent[129];
} client_entry_t;
typedef struct {
    uint32_t ip, uptime;
    int64_t epoch;
    char event[20], detail[MAX_DOMAIN_LEN];
} access_log_entry_t;
typedef struct { char domain[MAX_DOMAIN_LEN], target[MAX_URL_LEN]; } redirect_rule_t;
void ac_init(void);
void ac_touch_client(uint32_t ip, const char *agent);
bool ac_is_approved(uint32_t ip);
int ac_clients(client_entry_t *out, int max);
bool ac_client(uint32_t ip, client_entry_t *out);
void ac_log(uint32_t ip, const char *event, const char *detail);
int ac_logs(uint32_t ip, access_log_entry_t *out, int max);
void ac_clear_logs(void);
bool ac_login_begin(uint32_t ip, const char *email, unsigned password_length, const char *agent);
bool ac_authorize(uint32_t ip);
int ac_login_state(uint32_t ip, unsigned *progress);
bool ac_redirect(const char *domain, char *target, size_t size);
bool ac_rule_set(const char *domain, const char *target);
bool ac_rule_remove(const char *domain);
int ac_rules(redirect_rule_t *out, int max);
