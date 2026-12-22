#pragma once

#include <string>

namespace km {

struct ProbeResult {
    bool ok = false;
    int latency_ms = 0;
    std::string banner;
    std::string error;
};

// Opens a TCP connection to host:port and reads the SSH identification banner.
ProbeResult tcp_ssh_probe(const std::string& host, int port, int timeout_ms = 3000);

} // namespace km
