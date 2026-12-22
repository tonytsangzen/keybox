#pragma once

#include "ai.h"
#include "crypto.h"
#include "database.h"
#include "netprobe.h"

#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace km {

struct ServiceOptions {
    std::string data_dir;
    std::string ssh_dir;
    std::string kube_dir; // default ~/.kube
    uint32_t kdf_iterations = 600000;
    int sweeper_interval_ms = 1000;
    // Periodic host liveness probe interval in milliseconds; 0 disables periodic probing.
    uint32_t host_probe_interval_ms = 60000;
};

struct KeyRow {
    int64_t id = 0;
    std::string name;
    std::string type_id;
    int bits = 0;
    std::string comment;
    std::string public_key;
    std::string fingerprint;
    std::string private_blob;
    std::optional<std::string> passphrase_enc;
    bool has_passphrase = false;
    bool is_ephemeral = false;
    std::string status;
    int64_t created_at = 0;
    std::optional<int64_t> expires_at;
    std::optional<int64_t> rotate_after_days;
    std::optional<int64_t> rotated_from;
    std::optional<int64_t> last_used_at;
    std::optional<int64_t> revoked_at;
    std::string notes;
};

struct DeploymentRow {
    int64_t id = 0;
    int64_t key_id = 0;
    std::string path;
    std::string public_path;
    int64_t exported_at = 0;
    std::string private_sha256;
    std::string public_sha256;
};

struct HostRow {
    int64_t id = 0;
    std::string name;
    std::string hostname;
    int port = 22;
    std::string username;
    std::string auth_type = "key";
    std::optional<int64_t> key_id;
    std::optional<std::string> password_enc;
    std::optional<std::string> sudo_password_enc; // optional dedicated sudo password (encrypted at rest)
    std::string notes;
    int64_t created_at = 0;
    int64_t updated_at = 0;
    std::optional<int64_t> last_connected_at;
    std::optional<int64_t> group_id;
    bool is_jump = false;                 // jump-host role: other hosts may route through this host
    std::optional<int64_t> jump_host_id;  // direct upstream jump host (must have is_jump = true)
    std::string probe_status = "unknown"; // "unknown" | "ok" | "failed" (latest TCP/SSH-banner probe)
    std::optional<int64_t> last_probe_at;
    std::string last_probe_error;
    std::optional<int64_t> last_probe_latency_ms;
    std::string last_probe_banner;
    std::string kind = "standard"; // "standard" | "kubenet" (Kubernetes host)
    std::string mac_address;        // normalized lowercase aa:bb:cc:dd:ee:ff (empty when unknown)
};

struct HostCredentials {
    HostRow host;
    bool use_key = true;
    std::string public_key;   // authorized_keys line ("ssh-ed25519 AAAA...")
    std::string private_key;  // decrypted OpenSSH private key armor
    std::string passphrase;   // passphrase for the private key (empty when none)
    std::string password;     // login password when use_key == false
};

struct HostMergeRequest {
    std::string id;
    int64_t host_id = 0;
    std::string host_name;
    std::vector<int64_t> duplicate_ids;
    std::vector<std::string> duplicate_names;
    std::string mac_address;
    int64_t created_at = 0;
};

struct RequestLogEntry {
    int64_t ts = 0;
    int duration_ms = 0;
    int status = 0;
    std::string source;
    std::string method;
    std::string path;
    std::string query;
    std::string operation;
    std::string client;
    std::string payload;
    std::string error_code;
    std::string error_message;
};

struct PortForwardRow {
    int64_t id = 0;
    std::string name;
    int64_t via_host_id = 0;
    std::string via_host_name;
    int local_port = 0;
    std::string remote_host;
    int remote_port = 0;
    int64_t created_at = 0;
    int64_t updated_at = 0;
};

struct DeployKeyTarget {
    HostRow host;
    std::string public_key;
    std::string key_name;
    std::string key_fingerprint;
    std::string stored_password; // empty when the host has no saved login password
};

struct HostGroupRow {
    int64_t id = 0;
    std::string name;
    int64_t created_at = 0;
    int host_count = 0;
};

struct JumpChain {
    std::vector<HostRow> hosts; // nearest jump host first, followed by its upstream jump hosts
    bool valid = false;         // true when the chain is non-empty and resolves cleanly
    std::string error;          // non-empty when configured relations are broken (cycle / too deep / missing)
    std::string spec;           // value for ssh -J
};

struct SshIdentityProbe {
    std::string path;
    bool inside_ssh_dir = false;
    bool parseable = false;
    bool encrypted = false;
    std::string fingerprint;
};

class Service {
public:
    explicit Service(ServiceOptions options);
    ~Service();
    Service(const Service&) = delete;
    Service& operator=(const Service&) = delete;

    static std::string default_data_dir();
    static std::string default_ssh_dir();
    static std::string default_kube_dir();
    static std::string expand_home(const std::string& path);

    const std::string& data_dir() const { return options_.data_dir; }
    const std::string& ssh_dir() const { return options_.ssh_dir; }
    const std::string& kube_dir() const { return options_.kube_dir; }

    void start_sweeper();
    void stop_sweeper();
    void enforce_lifecycle();

    // Vault
    nlohmann::json status();
    nlohmann::json setup_vault(const std::string& password);
    nlohmann::json unlock_vault(const std::string& password);
    nlohmann::json unlock_vault_biometric();
    nlohmann::json vault_biometric_enable();
    nlohmann::json vault_biometric_disable();
    nlohmann::json lock_vault();
    nlohmann::json change_master_password(const std::string& current_password, const std::string& new_password);

    // UI-only lock: hides the main interface while keeping the vault unlocked and existing MCP grants active.
    bool is_ui_locked();
    nlohmann::json lock_ui();
    nlohmann::json unlock_ui(const std::string& password);
    nlohmann::json unlock_ui_biometric();
    nlohmann::json set_auto_lock_seconds(const nlohmann::json& params);

    // Keys
    nlohmann::json list_keys();
    nlohmann::json get_key(int64_t id);
    nlohmann::json create_key(const nlohmann::json& params);
    nlohmann::json update_key(int64_t id, const nlohmann::json& params);
    nlohmann::json delete_key(int64_t id, bool force);
    nlohmann::json passphrase_action(int64_t id, const std::string& action, const nlohmann::json& params);
    nlohmann::json reveal_passphrase(int64_t id);
    nlohmann::json rotate_key(int64_t id, const nlohmann::json& params);
    nlohmann::json revoke_key(int64_t id, bool remove_deployments);
    nlohmann::json export_key(int64_t id, const nlohmann::json& params);
    nlohmann::json remove_deployment(int64_t key_id, int64_t deployment_id, bool force);

    // ~/.ssh integration
    nlohmann::json scan_ssh_dir();
    nlohmann::json import_keys(const nlohmann::json& params);
    nlohmann::json scan_ssh_hosts();
    nlohmann::json import_ssh_hosts(const nlohmann::json& params);

    // Hosts
    nlohmann::json list_hosts();
    nlohmann::json get_host(int64_t id);
    nlohmann::json create_host(const nlohmann::json& params);
    nlohmann::json update_host(int64_t id, const nlohmann::json& params);
    nlohmann::json delete_host(int64_t id);
    nlohmann::json reveal_host_password(int64_t id);
    nlohmann::json test_host(int64_t id);
    // Called after an authenticated SSH connection: records the remotely detected MAC and, when
    // another host shares it, queues a same-MAC merge request for user confirmation.
    nlohmann::json report_host_mac(int64_t host_id, const std::string& mac_address);
    nlohmann::json list_host_merge_requests();
    nlohmann::json approve_host_merge_request(const std::string& request_id);
    nlohmann::json dismiss_host_merge_request(const std::string& request_id);
    nlohmann::json connect_host(int64_t id, const nlohmann::json& params);
    // Resolves the stored login material for the built-in SSH client (requires an unlocked vault).
    HostCredentials host_credentials(int64_t id);
    // Resolves the password fed to non-interactive sudo (dedicated sudo password, or saved login password for
    // password-auth hosts). Internal use only; never exposed over HTTP.
    std::optional<std::string> host_sudo_password_for_internal_use(int64_t host_id);
    // Resolves credentials for the jump hosts of a host, ordered from outermost to the nearest jump host.
    std::vector<HostCredentials> host_jump_credentials(int64_t host_id);
    // Resolves the full SSH connection chain for a host: outermost jump ... nearest jump, target last.
    std::vector<HostCredentials> host_connection_chain(int64_t host_id);
    // Resolves a host + active key public material for password-based key deployment.
    DeployKeyTarget deploy_key_target(int64_t host_id, int64_t key_id);
    // Appends a non-secret activity log entry.
    void record_audit(const std::string& action, const std::string& entity_type, std::optional<int64_t> entity_id,
                      const std::string& subject, const std::string& detail);

    // Internal: vault-key field encryption for SQLite text columns (legacy plaintext is tolerated on read).
    std::string db_encrypt_text(const std::string& plaintext, bool deterministic = false);
    std::string db_decrypt_text(const std::string& stored);

    // MCP approval persistence: tokens are stored encrypted with the vault key and matched by an
    // irreversible hash; auto-approval rules persist only the fingerprint hash, never raw values.
    nlohmann::json mcp_load_state();
    std::string mcp_encrypt_secret(const std::string& plaintext);
    std::string mcp_decrypt_secret(const std::string& sealed);
    void mcp_persist_grant(const nlohmann::json& grant);
    void mcp_persist_auto_rule(const nlohmann::json& rule);
    void mcp_delete_grant_row(const std::string& id);
    void mcp_delete_auto_rule_row(const std::string& id);
    void mcp_touch_grant_row(const std::string& id, int64_t last_used_at);
    void mcp_clear_persisted();

    // Host groups
    nlohmann::json list_host_groups();
    nlohmann::json create_host_group(const nlohmann::json& params);
    nlohmann::json rename_host_group(int64_t id, const nlohmann::json& params);
    nlohmann::json delete_host_group(int64_t id);
    nlohmann::json assign_hosts_to_group(int64_t group_id, const nlohmann::json& params);
    // Bulk-sets jump_host_id for every host in a group (null clears it -> direct).
    nlohmann::json set_group_jump_host(int64_t group_id, const nlohmann::json& params);

    // ~/.kube directory integration: encrypted kubeconfig vault + import/export
    nlohmann::json scan_kube_dir();
    nlohmann::json list_kube_configs();
    nlohmann::json get_kube_config(int64_t id);
    nlohmann::json get_kube_config_detail(int64_t id);
    nlohmann::json import_kube_configs(const nlohmann::json& params);
    nlohmann::json update_kube_config(int64_t id, const nlohmann::json& params);
    nlohmann::json export_kube_config(int64_t id, const nlohmann::json& params);
    nlohmann::json delete_kube_config(int64_t id);
    // Decrypted kubeconfig content for in-process consumers (MCP kubectl); never expose this over HTTP.
    std::string kube_config_content_for_internal_use(int64_t id);

    // SSH local port forwarding rules (runtime tunnels are managed by the SSH client manager)
    nlohmann::json list_port_forwards();
    nlohmann::json get_port_forward(int64_t id);
    nlohmann::json create_port_forward(const nlohmann::json& params);
    nlohmann::json update_port_forward(int64_t id, const nlohmann::json& params);
    nlohmann::json delete_port_forward(int64_t id);

    // LLM configuration + security pre-review + terminal assistant.
    nlohmann::json ai_get_config();
    nlohmann::json ai_save_config(const nlohmann::json& params);
    nlohmann::json ai_test_connection();
    using AiToolExecutor = std::function<nlohmann::json(const std::string& name, const nlohmann::json& arguments)>;
    nlohmann::json ai_chat(const nlohmann::json& params, const AiToolExecutor& tool_executor = {});
    nlohmann::json ai_review(const nlohmann::json& params);

    // Audit: operation activity log + sanitized/encrypted request audit log.
    nlohmann::json list_audit(int limit);
    void record_request_log(RequestLogEntry entry);
    nlohmann::json list_request_log(int limit);

private:
    void require_unlocked() const;
    std::string biometric_keychain_account() const;
    void audit(const std::string& action, const std::string& entity_type, std::optional<int64_t> entity_id,
               const std::string& subject, const std::string& detail);

    KeyRow load_key(int64_t id);
    std::optional<KeyRow> find_key_by_fingerprint(const std::string& fingerprint);
    std::vector<DeploymentRow> deployments_for_key(int64_t key_id);
    nlohmann::json key_to_json(const KeyRow& key);
    nlohmann::json deployment_to_json(const DeploymentRow& dep);

    // Returns the unsealed PEM and the current passphrase (empty when unencrypted).
    // Throws passphrase_required when the key is encrypted and its passphrase is not stored.
    std::pair<std::string, std::string> open_key_material(const KeyRow& key);
    std::string encrypt_blob(const std::string& plaintext) const;
    std::string decrypt_blob(const std::string& sealed) const;

    std::string ensure_ssh_dir();
    std::string default_export_filename(const KeyRow& key);
    nlohmann::json export_key_locked(const KeyRow& key, const std::optional<std::string>& filename, bool overwrite,
                                     std::vector<std::string>& warnings);
    // Hosts currently bound to this key (used when export updates ~/.ssh/config).
    std::vector<HostRow> hosts_bound_to_key(int64_t key_id);
    // Binds identity_path in ~/.ssh/config for hosts bound to the key; returns the JSON summary.
    nlohmann::json bind_key_config(const KeyRow& key, const std::string& identity_path,
                                   std::vector<std::string>& warnings);
    // Removes a deployment's files and row. Returns true when the row was removed.
    bool cleanup_deployment(const DeploymentRow& dep, bool force, std::vector<std::string>& warnings);
    nlohmann::json expire_one(KeyRow& key, int64_t now);

    HostRow load_host(int64_t id);
    HostCredentials credentials_for_host_row(const HostRow& host);
    nlohmann::json host_to_json(const HostRow& host);
    PortForwardRow load_port_forward(int64_t id);
    nlohmann::json port_forward_to_json(const PortForwardRow& row);
    void validate_port_forward_fields(const std::string& name, int64_t via_host_id, int local_port,
                                      const std::string& remote_host, int remote_port, int64_t exclude_id);
    HostGroupRow load_host_group(int64_t id);
    std::vector<HostGroupRow> list_host_group_rows();
    nlohmann::json host_group_to_json(const HostGroupRow& group);
    std::string validate_group_name(const std::string& raw);
    void require_group_exists(int64_t group_id);
    void validate_key_name(const std::string& name);

    // Host jump-role / jump-relation helpers (callers hold mu_).
    int64_t count_jump_dependents(int64_t host_id);
    void validate_jump_parent(int64_t host_id, int64_t parent_id);
    JumpChain build_jump_chain(const HostRow& start);
    nlohmann::json jump_hop_json(const HostRow& hop);
    // Merges hosts sharing the same non-empty mac_address. keep_current=true keeps host_id as the
    // survivor (host edit); false keeps the oldest host (create/import). Returns survivor id + merged list.
    nlohmann::json merge_hosts_by_mac_locked(int64_t host_id, bool keep_current);

    void insert_request_log_locked(const RequestLogEntry& entry);
    void flush_pending_request_logs_locked();
    AiConfig load_ai_config_locked();

    // Periodic host liveness probing (sweeper thread; network I/O happens outside mu_).
    void probe_hosts_cycle();
    bool apply_host_probe_result_locked(int64_t id, const std::string& expected_hostname, int expected_port,
                                        const ProbeResult& probe);

    // Host import helpers (callers hold mu_ and the vault is unlocked).
    SshIdentityProbe probe_ssh_identity(const std::string& path);
    std::string display_ssh_path(const std::string& path) const;
    std::optional<std::pair<KeyRow, std::string>> match_default_identity();
    std::optional<KeyRow> key_at_deployment_path(const std::string& path);

    ServiceOptions options_;
    std::recursive_mutex mu_;
    std::unique_ptr<Database> db_;
    crypto::Key256 vault_key_{};
    bool unlocked_ = false;
    bool ui_locked_ = false;
    std::vector<HostMergeRequest> host_merge_requests_;
    std::set<std::string> dismissed_host_merges_;
    std::vector<RequestLogEntry> pending_request_logs_;
    int request_log_writes_ = 0;

    std::thread sweeper_;
    std::mutex sweep_mu_;
    std::condition_variable sweep_cv_;
    bool sweep_stop_ = false;
    std::atomic<bool> host_probe_stop_{false};
    std::chrono::steady_clock::time_point next_host_probe_at_{};
};

} // namespace km
