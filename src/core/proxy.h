#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace keybox {

enum class ProxyType { None, Socks5, Socks4, Socks4a, HttpConnect };

struct ProxyEndpoint {
    ProxyType type = ProxyType::None;
    std::string host;
    int port = 0;
    std::string username;
    std::string password;

    bool valid() const { return type != ProxyType::None && !host.empty() && port > 0 && port <= 65535; }
    std::string type_label() const;
};

struct ProxySettings {
    ProxyEndpoint endpoint;
    std::vector<std::string> exceptions;
};

struct ProxyError {
    std::string code; // proxy_unavailable | proxy_timeout | proxy_auth_failed | target_unreachable | target_refused | proxy_error
    std::string message;
    bool transient = false;
};

using ProxySocket = std::intptr_t;
constexpr ProxySocket kInvalidProxySocket = static_cast<ProxySocket>(-1);

// Detects the active system proxy (CFNetwork on macOS, environment variables elsewhere).
// KEYBOX_SYSTEM_PROXY=0 disables detection; KEYBOX_PROXY_URL overrides it (for tests/manual use).
ProxySettings detect_system_proxy();

// Returns true when the target should bypass the proxy (loopback, proxy exceptions, local networks).
bool proxy_bypasses_host(const ProxySettings& settings, const std::string& host, bool skip_local_networks);

// Connects to target_host:target_port through the given proxy, returning a blocking connected socket.
// The target hostname is sent to the proxy as-is so remote DNS works for intranet names.
ProxySocket proxy_connect_target(const ProxyEndpoint& proxy, const std::string& target_host, int target_port,
                                 int timeout_ms, ProxyError& error,
                                 const std::atomic<bool>* cancelled = nullptr);
void close_proxy_socket(ProxySocket socket);

// Environment overrides for child processes (kubectl) that only speak HTTP(S) proxy env vars.
std::vector<std::pair<std::string, std::string>> proxy_child_env(const ProxyEndpoint& proxy);

} // namespace keybox
