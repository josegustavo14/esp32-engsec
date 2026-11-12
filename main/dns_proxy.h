#pragma once
#include <stdint.h>

// IP (host byte order) do ESP32 na interface AP — usada para onde
// mandamos clientes não aprovados / domínios bloqueados.
void dns_proxy_start(uint32_t ap_ip_host_order);
