#pragma once

#include "proxy.h"

#include <string>
#include <vector>

namespace keybox {

struct ProbeResult {
    bool ok = false;
    int latency_ms = 0;
    std::string banner;
    std::string error;
    std::string error_code;
    bool via_proxy = false;
    bool proxy_transient = false;
};

// Sends an ICMP echo request (Ping) to host and waits for an echo reply. Does not open SSH/TCP sessions.
ProbeResult ping_probe(const std::string& host, int timeout_ms = 3000);

// Probes reachability through a proxy by opening a tunnel to host:port (no login, no credentials sent).
// Used instead of ICMP for targets that require the system proxy.
ProbeResult proxy_tcp_probe(const ProxyEndpoint& proxy, const std::string& host, int port, int timeout_ms = 3000);

struct LocalNetwork {
    std::string interface_name;
    std::string address;
    std::string netmask;
    std::string cidr; // network/prefix, e.g. 192.168.1.0/24
};

// Enumerates currently active local IPv4 interfaces and their subnets (cached briefly).
std::vector<LocalNetwork> local_ipv4_networks();

// Returns true when the target IPv4 address/hostname resolves into one of the local IPv4 subnets.
bool ip_in_local_networks(const std::string& address, const std::vector<LocalNetwork>& networks);
bool host_in_local_networks(const std::string& host, const std::vector<LocalNetwork>& networks);

} // namespace keybox
