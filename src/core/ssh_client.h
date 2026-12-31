#pragma once

#include "service.h"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace keybox::sshclient {

// Result of appending a public key to a remote ~/.ssh/authorized_keys.
struct AuthorizedKeyDeployResult {
    std::string path;
    bool changed = false;
    bool already_present = false;
};

// Connects with the supplied credentials (password or key), verifies the host key against
// Keybox's known_hosts database (TOFU) and appends public_key to the remote ~/.ssh/authorized_keys via SFTP.
AuthorizedKeyDeployResult deploy_authorized_key(Service& service, const HostCredentials& creds,
                                                const std::string& public_key, const std::string& key_label);

// Sink used by the HTTP layer to stream SSE events without coupling core to httplib.
struct StreamSink {
    std::function<bool(const char* data, size_t len)> write;
    std::function<void()> done;
};

// Built-in SSH client: interactive terminal sessions (PTY over libssh2) plus
// SCP batch transfers and SFTP directory browsing.
class SshClientManager {
public:
    explicit SshClientManager(Service& service);
    ~SshClientManager();
    SshClientManager(const SshClientManager&) = delete;
    SshClientManager& operator=(const SshClientManager&) = delete;

    // ---- terminal sessions ----
    nlohmann::json create_session(const nlohmann::json& params);
    // Cancels an in-flight create_session attempt identified by params.connect_id.
    bool cancel_connect(const std::string& connect_id);
    nlohmann::json list_sessions();
    nlohmann::json get_session(const std::string& id);
    // Pending host-key confirmation requests (backend blocks the connection until the user approves/denies).
    nlohmann::json list_host_key_requests();
    nlohmann::json approve_host_key_request(const std::string& id);
    nlohmann::json deny_host_key_request(const std::string& id);
    void cancel_pending_host_keys();
    void close_session(const std::string& id);
    uint64_t open_stream(const std::string& id);
    // Writes the next batch of SSE events; returns false when the HTTP connection should be dropped.
    bool step_stream(uint64_t sub_id, StreamSink& sink);
    void close_stream(uint64_t sub_id);
    void input(const std::string& id, const std::string& data);
    void resize(const std::string& id, int cols, int rows);

    // Connects to the host with a login password (or the host's saved password when password is
    // empty) and appends the active key's public key to the remote ~/.ssh/authorized_keys.
    nlohmann::json deploy_public_key(int64_t host_id, int64_t key_id, const std::string& password, bool bind_host);

    // Runs a non-interactive remote command over SSH (supports jump chains) and captures stdout/stderr.
    nlohmann::json exec_command(int64_t host_id, const std::string& command, int timeout_ms, size_t max_output_bytes,
                                bool use_sudo = false);

    // ---- remote files (SFTP) ----
    nlohmann::json list_remote(const std::string& id, const std::string& path);
    nlohmann::json make_remote_dir(const std::string& id, const std::string& path);

    // ---- transfers (SCP batches) ----
    // Temp directory where the HTTP layer stages browser-dropped files.
    std::string upload_temp_dir() const;
    nlohmann::json register_upload(const std::string& filename, const std::string& temp_path, uint64_t size);
    nlohmann::json start_upload(const std::string& id, const nlohmann::json& params);
    nlohmann::json start_download(const std::string& id, const nlohmann::json& params);
    nlohmann::json list_transfers(const std::string& id);
    nlohmann::json cancel_transfer(const std::string& id, const std::string& job_id);

    // ---- synchronous single-file SCP transfers (used by MCP controlled tools) ----
    nlohmann::json scp_upload_file(int64_t host_id, const std::string& local_path,
                                   const std::string& remote_path);
    nlohmann::json scp_download_file(int64_t host_id, const std::string& remote_path,
                                     const std::string& local_path);

    // ---- local files ----
    nlohmann::json list_local(const std::string& path);

    // ---- SSH local port forwarding (127.0.0.1:local_port -> remote_host:remote_port via SSH host/jump chain) ----
    nlohmann::json start_port_forward(const nlohmann::json& rule);
    nlohmann::json stop_port_forward(int64_t id);
    nlohmann::json forward_status(int64_t id);
    // Internal on-demand tunnel (negative key) used by cluster entries: listens on 127.0.0.1:<ephemeral>
    // and forwards each connection through the selected SSH host chain to remote_host:remote_port.
    nlohmann::json ensure_ephemeral_tunnel(int64_t key, int64_t via_host_id, const std::string& remote_host, int remote_port);
    void stop_ephemeral_tunnel(int64_t key);
    void stop_all_forwards();
    void stop_forwards_for_host(int64_t via_host_id);

    // Closes every session and cancels/joins transfer jobs, keeping the manager usable.
    void close_all_sessions();
    // Stops all sessions and joins worker threads. Safe to call more than once.
    void shutdown();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace keybox::sshclient
