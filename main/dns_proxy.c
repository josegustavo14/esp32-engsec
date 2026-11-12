#include "dns_proxy.h"
#include "access_control.h"

#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <ctype.h>
#include "lwip/sockets.h"
#include "lwip/inet.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "dns_proxy";

#define DNS_PORT        53
#define BUF_SIZE        512
#define UPSTREAM_DNS_IP "8.8.8.8"   // troque pelo DNS que preferir (1.1.1.1 etc.)
#define UPSTREAM_TIMEOUT_MS 2000

static uint32_t s_ap_ip_host_order = 0;

// -------------------------------------------------------------
// Extrai o nome de domínio (ex: "www.exemplo.com") do pacote DNS
// a partir do offset 12 (inicio da secao de pergunta).
// Retorna o tamanho em bytes do QNAME codificado (incluindo o
// terminador 0x00), ou -1 em erro.
// -------------------------------------------------------------
static int parse_qname(const uint8_t *buf, int len, char *out, int out_size) {
    int pos = 12;
    int out_pos = 0;
    out[0] = '\0';

    while (pos < len) {
        uint8_t label_len = buf[pos];
        if (label_len == 0) {
            pos += 1;
            return pos - 12;
        }
        if (label_len > 63 || pos + 1 + label_len >= len || out_pos + label_len + 1 >= out_size) return -1;

        if (out_pos > 0 && out_pos < out_size - 1) {
            out[out_pos++] = '.';
        }
        for (int i = 0; i < label_len && out_pos < out_size - 1; i++) {
            unsigned char ch = buf[pos + 1 + i];
            if (!isalnum(ch) && ch != '-' && ch != '_') return -1;
            out[out_pos++] = tolower(ch);
        }
        out[out_pos] = '\0';
        pos += 1 + label_len;
    }
    return -1;
}

// -------------------------------------------------------------
// Monta, em 'buf' (que já contém a QUERY original), uma resposta
// com UM registro A apontando para 'answer_ip' (host byte order).
// Retorna o novo tamanho total do pacote.
// -------------------------------------------------------------
static int build_a_response(uint8_t *buf, int qlen, uint32_t answer_ip_host_order) {
    // Flags: QR=1 (resposta), Opcode=0, AA=0, TC=0, RD=copiado da query,
    // RA=1, Z=0, RCODE=0 (NOERROR)
    uint8_t rd_bit = buf[2] & 0x01;
    buf[2] = 0x80 | rd_bit;     // QR=1
    buf[3] = 0x80;              // RA=1, RCODE=0

    // ANCOUNT = 1
    buf[6] = 0x00;
    buf[7] = 0x01;
    buf[8] = buf[9] = buf[10] = buf[11] = 0;

    int pos = qlen; // logo depois da pergunta original (QNAME+QTYPE+QCLASS)

    // NAME: ponteiro para o nome na secao de pergunta (offset 12)
    buf[pos++] = 0xC0;
    buf[pos++] = 0x0C;

    // TYPE = A (1)
    buf[pos++] = 0x00; buf[pos++] = 0x01;
    // CLASS = IN (1)
    buf[pos++] = 0x00; buf[pos++] = 0x01;
    // TTL = 60s
    buf[pos++] = 0x00; buf[pos++] = 0x00; buf[pos++] = 0x00; buf[pos++] = 0x00;
    // RDLENGTH = 4
    buf[pos++] = 0x00; buf[pos++] = 0x04;
    // RDATA = IP (big-endian)
    buf[pos++] = (answer_ip_host_order >> 24) & 0xFF;
    buf[pos++] = (answer_ip_host_order >> 16) & 0xFF;
    buf[pos++] = (answer_ip_host_order >> 8) & 0xFF;
    buf[pos++] = (answer_ip_host_order) & 0xFF;

    return pos;
}

static void build_nxdomain_response(uint8_t *buf) {
    uint8_t rd_bit = buf[2] & 0x01;
    buf[2] = 0x80 | rd_bit;     // QR=1
    buf[3] = 0x83;              // RA=1, RCODE=3 (NXDOMAIN)
    buf[6] = 0x00; buf[7] = 0x00; // ANCOUNT = 0
    buf[8] = buf[9] = buf[10] = buf[11] = 0;
}

// Repassa a consulta para um DNS de verdade (upstream) e devolve a
// resposta para o cliente original. Uso simples/sincrono — adequado
// para um numero pequeno de clientes simultaneos.
static int forward_to_upstream(const uint8_t *query, int qlen, uint8_t *resp_out, int resp_max) {
    int up_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (up_sock < 0) return -1;

    struct timeval tv = { .tv_sec = UPSTREAM_TIMEOUT_MS / 1000,
                           .tv_usec = (UPSTREAM_TIMEOUT_MS % 1000) * 1000 };
    setsockopt(up_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in up_addr = {0};
    up_addr.sin_family = AF_INET;
    up_addr.sin_port = htons(DNS_PORT);
    inet_pton(AF_INET, UPSTREAM_DNS_IP, &up_addr.sin_addr);

    if (connect(up_sock, (struct sockaddr *)&up_addr, sizeof(up_addr)) < 0) { close(up_sock); return -1; }
    int sent = send(up_sock, query, qlen, 0);
    if (sent < 0) { close(up_sock); return -1; }

    struct sockaddr_in from;
    socklen_t fromlen = sizeof(from);
    int n = recvfrom(up_sock, resp_out, resp_max, 0,
                      (struct sockaddr *)&from, &fromlen);
    close(up_sock);
    if (n < 12 || resp_out[0] != query[0] || resp_out[1] != query[1]) return -1;
    return n;
}

static void dns_proxy_task(void *arg) {
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (sock < 0) {
        ESP_LOGE(TAG, "Falha ao criar socket DNS");
        vTaskDelete(NULL);
        return;
    }

    struct sockaddr_in server_addr = {0};
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(DNS_PORT);
    server_addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        ESP_LOGE(TAG, "Falha ao dar bind na porta 53");
        close(sock);
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "Proxy DNS ativo na porta 53");

    uint8_t buf[BUF_SIZE];
    char domain[MAX_DOMAIN_LEN];

    while (1) {
        struct sockaddr_in client_addr;
        socklen_t addr_len = sizeof(client_addr);
        int len = recvfrom(sock, buf, sizeof(buf), 0,
                            (struct sockaddr *)&client_addr, &addr_len);
        if (len <= 12 || (buf[2] & 0xF8) || buf[4] != 0 || buf[5] != 1) continue;

        int qname_len = parse_qname(buf, len, domain, sizeof(domain));
        if (qname_len < 0) continue;
        int total_q = 12 + qname_len + 4;
        if (total_q > len || total_q + 16 > BUF_SIZE) continue;
        uint16_t qtype = ((uint16_t)buf[total_q-4] << 8) | buf[total_q-3];
        uint16_t qclass = ((uint16_t)buf[total_q-2] << 8) | buf[total_q-1];
        if (qclass != 1) continue;

        uint32_t client_ip_host = ntohl(client_addr.sin_addr.s_addr);
        ac_touch_client(client_ip_host,NULL);

        // -------------------------------------------------------
        // 1) Cliente ainda nao passou pelo portal -> redireciona
        //    qualquer dominio para o IP do ESP32 (efeito captive
        //    portal). Loga como "nao aprovado".
        // -------------------------------------------------------
        if (!ac_is_approved(client_ip_host)) {
            int resp_len = total_q;
            if (qtype == 1) resp_len = build_a_response(buf, total_q, s_ap_ip_host_order);
            else { build_nxdomain_response(buf); buf[3] = 0x80; }
            sendto(sock, buf, resp_len, 0,
                   (struct sockaddr *)&client_addr, addr_len);
            ac_log(client_ip_host,"dns_portal",domain);
            continue;
        }

        char target[MAX_URL_LEN];
        if(ac_redirect(domain,target,sizeof(target))) {
            int resp_len=total_q;
            if(qtype==1)resp_len=build_a_response(buf,total_q,s_ap_ip_host_order);
            else {build_nxdomain_response(buf);buf[3]=0x80;}
            sendto(sock,buf,resp_len,0,(struct sockaddr*)&client_addr,addr_len);
            ac_log(client_ip_host,"dns_redirect",domain);
            continue;
        }

        // -------------------------------------------------------
        // 3) Liberado -> repassa para o DNS real e loga o acesso.
        // -------------------------------------------------------
        uint8_t resp[BUF_SIZE];
        int resp_len = forward_to_upstream(buf, len, resp, sizeof(resp));
        if (resp_len > 0) {
            sendto(sock, resp, resp_len, 0,
                   (struct sockaddr *)&client_addr, addr_len);
        }
        ac_log(client_ip_host,resp_len>0?"dns":"erro_dns",domain);
    }
}

void dns_proxy_start(uint32_t ap_ip_host_order) {
    s_ap_ip_host_order = ap_ip_host_order;
    xTaskCreate(dns_proxy_task, "dns_proxy", 4096, NULL, 5, NULL);
}
