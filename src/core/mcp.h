#pragma once

#include "service.h"
#include "ssh_client.h"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace keybox {

// MCP (Model Context Protocol) over Streamable HTTP + popup-based user authorization.
// The agent never receives SSH private keys, key passphrases, host passwords or kubeconfig contents.
class McpManager {
public:
    McpManager(Service& service, sshclient::SshClientManager& ssh);
    ~McpManager();
    McpManager(const McpManager&) = delete;
    McpManager& operator=(const McpManager&) = delete;

    void set_port(int port);
    std::string endpoint_url() const;

    // ---- unauthenticated loopback bootstrap for agents (outside /api token auth) ----
    nlohmann::json create_auth_request(const nlohmann::json& params);
    nlohmann::json poll_auth_request(const std::string& request_id, const std::string& poll_secret);

    // ---- UI management (behind the normal UI session token) ----
    nlohmann::json list_pending_requests();
    nlohmann::json approve_request(const std::string& id, const nlohmann::json& params);
    nlohmann::json deny_request(const std::string& id);
    nlohmann::json list_grants();
    nlohmann::json extend_grant(const std::string& id, const nlohmann::json& params);
    nlohmann::json revoke_grant(const std::string& id);
    nlohmann::json list_auto_rules();
    nlohmann::json extend_auto_rule(const std::string& id, const nlohmann::json& params);
    nlohmann::json revoke_auto_rule(const std::string& id);
    nlohmann::json info();
    // Number of pending authorization requests (safe to read while the UI is locked; no request details).
    std::size_t pending_count();

    // ---- MCP Streamable HTTP JSON-RPC ----
    struct RpcResponse {
        int http_status = 200;
        bool has_body = true;
        nlohmann::json body;
        std::vector<std::pair<std::string, std::string>> headers;
    };
    // bearer_token may come from Authorization, Mcp-Session-Id or X-Keybox-Mcp-Token.
    RpcResponse handle_rpc(const std::string& bearer_token, const nlohmann::json& body);

    // Vault lock / shutdown: revoke every grant and deny pending requests (wakes blocked initialize calls).
    void revoke_all();
    void shutdown();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace keybox
