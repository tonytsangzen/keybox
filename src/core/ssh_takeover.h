#pragma once

#include "service.h"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <memory>
#include <string>

namespace keybox::sshtakeover {

// Short per-data-dir runtime directory under the system temp dir (sockets + host state file).
std::string runtime_dir(const std::string& data_dir);
std::string agent_socket_path(const std::string& runtime_dir, int64_t host_id);
std::string askpass_socket_path(const std::string& runtime_dir);

// Absolute path of the currently running executable (used by generated shim scripts).
std::string executable_path();

// CLI helper entry points invoked before normal server startup:
//   keybox --ssh-shim <real-ssh-path> [ssh args...]
//   keybox --ssh-askpass [prompt]
int run_shim_mode(int argc, char** argv);
int run_askpass_mode(int argc, char** argv);

} // namespace keybox::sshtakeover

namespace keybox {

// Global watcher for system ssh takeover requests: per-host local ssh-agent sockets and the
// askpass password channel. Private keys and passwords are decrypted only on demand inside
// Service and zeroed immediately after signing / handing to the requesting ssh process.
class SshTakeoverManager {
public:
    explicit SshTakeoverManager(Service& service);
    ~SshTakeoverManager();
    SshTakeoverManager(const SshTakeoverManager&) = delete;
    SshTakeoverManager& operator=(const SshTakeoverManager&) = delete;

    nlohmann::json status();
    nlohmann::json enable();
    nlohmann::json disable();
    // Re-applies config bindings, state map and listeners (after unlock or host mutations).
    void sync_bindings();
    void on_vault_locked();
    void on_ui_locked();
    void shutdown();

    // In-app approval queue (first use of a host in a terminal session).
    nlohmann::json list_pending_requests();
    nlohmann::json approve_request(const std::string& id);
    nlohmann::json deny_request(const std::string& id);
    std::size_t pending_count();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace keybox
