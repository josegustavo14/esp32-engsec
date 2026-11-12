#pragma once
// Shared address space (RFC 6598). Avoid Android's RFC1918 DNS probe rejection.
#define PORTAL_IP "100.64.0.1"
#define PORTAL_URL "http://" PORTAL_IP "/"
#define PORTAL_SUBNET_HOST 0x64400000UL
