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

namespace keybox {

struct ServiceOptions {
    std::string data_dir;
    std::string ssh_dir;
    std::string kube_dir; // default ~/.kube
    uint32_t kdf_iterations = 600000;
    int sweeper_interval_ms = 1000;
    // Periodic host liveness probe interval in milliseconds; 0 disables periodic probing.
    uint32_t host_probe_interval_ms = 300000;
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

struct ProxyRow {
    int64_t id = 0;
    std::string name;
    std::string type = "http";
    std::string host;
    int port = 0;
    std::string username;
    std::string password_enc;
    int64_t created_at = 0;
    int64_t updated_at = 0;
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
    std::vector<std::string> extra_ips; // additional addresses for the same device (primary is hostname)
    nlohmann::json address_probes = nlohmann::json::object(); // address -> {status, at, latency_ms, error, banner}
    std::optional<int64_t> proxy_id;       // host default proxy (mutually exclusive with jump_host_id)
    nlohmann::json address_jumps = nlohmann::json::object(); // lowercase address -> jump host id, or null for direct override
    nlohmann::json address_proxies = nlohmann::json::object(); // lowercase address -> proxy id
    nlohmann::json address_ports = nlohmann::json::object(); // lowercase address -> port override
    bool ignore_known_hosts = false; // skip host key verification for this host
};

struct HostCredentials {
    HostRow host;
    bool use_key = true;
    std::string public_key;   // authorized_keys line ("ssh-ed25519 AAAA...")
    std::string private_key;  // decrypted OpenSSH private key armor
    std::string passphrase;   // passphrase for the private key (empty when none)
    std::string password;     // login password when use_key == false
    ProxyEndpoint proxy;      // first-hop system proxy when this hop must go through one
    bool use_proxy = false;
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
    bool auto_start = false;
    std::string creator_fingerprint_hash; // MCP creator fingerprint hash; empty for UI-created rules
};

struct PasswordEntryRow {
    int64_t id = 0;
    std::string name;
    std::string account;
    std::string password_enc;
    std::string url;
    std::string category;
    std::optional<int64_t> group_id;
    std::string notes;
    std::string auth_policy = "deny";
    int64_t created_at = 0;
    int64_t updated_at = 0;
};

struct PasswordGroupRow {
    int64_t id = 0;
    std::string name;
    int64_t created_at = 0;
    int entry_count = 0;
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

struct SecurityPolicyModes {
    std::string none = "allow";
    std::string low = "approve";
    std::string high = "approve";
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

struct SshTakeoverHostInfo {
    int64_t id = 0;
    std::string name;
    std::string hostname;
    int port = 22;
    std::string username;
    std::string auth_type = "key";
    bool has_key = false;
    std::string key_name;
    std::string key_fingerprint;
    std::string public_blob;
    std::string public_line;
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
    nlohmann::json unlock_vault_biometric(const std::string& attestation = "");
    nlohmann::json vault_biometric_enable();
    nlohmann::json vault_biometric_disable();
    nlohmann::json lock_vault();
    nlohmann::json change_master_password(const std::string& current_password, const std::string& new_password);

    // UI-only lock: hides the main interface while keeping the vault unlocked and existing MCP grants active.
    bool is_ui_locked();
    nlohmann::json lock_ui();
    nlohmann::json unlock_ui(const std::string& password);
    nlohmann::json unlock_ui_biometric(const std::string& attestation = "");
    nlohmann::json set_auto_lock_seconds(const nlohmann::json& params);

    // Network routing settings: optional global fallback jump host + same-intranet proxy bypass.
    nlohmann::json get_network_settings();
    nlohmann::json set_network_settings(const nlohmann::json& params);
    nlohmann::json list_proxies();
    nlohmann::json create_proxy(const nlohmann::json& params);
    nlohmann::json update_proxy(int64_t id, const nlohmann::json& params);
    nlohmann::json delete_proxy(int64_t id);
    std::optional<int64_t> global_jump_host_for_address(const std::string& address);

    // Background host liveness scan settings (single-threaded, sequential).
    nlohmann::json get_host_probe_settings();
    nlohmann::json set_host_probe_settings(const nlohmann::json& params);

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

    // Keybox-owned known_hosts database (independent of ~/.ssh/known_hosts).
    nlohmann::json known_host_verify(const std::string& hostname, int port, const std::string& key_type,
                                     const std::string& key_blob_b64);
    nlohmann::json known_host_trust(const std::string& hostname, int port, const std::string& key_type,
                                    const std::string& key_blob_b64, const std::string& fingerprint);
    nlohmann::json list_known_hosts();
    nlohmann::json delete_known_host(int64_t id);

    // ~/.ssh integration
    nlohmann::json scan_ssh_dir();
    nlohmann::json import_keys(const nlohmann::json& params);
    nlohmann::json scan_ssh_hosts();
    nlohmann::json import_ssh_hosts(const nlohmann::json& params);

    // Hosts
    nlohmann::json list_hosts(bool include_forbidden = true);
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
    std::vector<HostCredentials> host_jump_credentials(int64_t host_id, const std::optional<std::string>& preferred_address = std::nullopt);
    // Resolves the full SSH connection chain for a host: outermost jump ... nearest jump, target last.
    // preferred_address chooses one of the host's own addresses; when empty and multiple addresses are alive,
    // require_choice rejects with multiple_addresses_alive (interactive UI), otherwise the fastest alive address is used.
    std::vector<HostCredentials> host_connection_chain(int64_t host_id, const std::optional<std::string>& preferred_address = std::nullopt,
                                                       bool require_choice = false);
    // Resolves a host + active key public material for password-based key deployment.
    DeployKeyTarget deploy_key_target(int64_t host_id, int64_t key_id);
    // Appends a non-secret activity log entry.
    void record_audit(const std::string& action, const std::string& entity_type, std::optional<int64_t> entity_id,
                      const std::string& subject, const std::string& detail);
    // Marks a host as successfully connected now (used by built-in SSH terminal history ordering).
    void mark_host_connected(int64_t id);
    // Returns the active system proxy endpoint to use for host, or an invalid endpoint for direct connections.
    ProxyEndpoint proxy_endpoint_for_host(const std::string& host);

    // Internal: vault-key field encryption for SQLite text columns (legacy plaintext is tolerated on read).
    std::string db_encrypt_text(const std::string& plaintext, bool deterministic = false);
    std::string db_decrypt_text(const std::string& stored);

    // System SSH takeover: config rebinding + cleanup of exported private key files, and
    // secret operations used by the local ssh-agent / askpass listeners (never exposed over HTTP).
    bool ssh_takeover_enabled();
    nlohmann::json ssh_takeover_apply(bool enable, const std::string& agent_socket_dir,
                                      std::vector<std::string>& warnings, std::vector<std::string>& removed_paths);
    nlohmann::json ssh_takeover_rebind(const std::string& agent_socket_dir);
    std::optional<SshTakeoverHostInfo> ssh_takeover_host_info(int64_t host_id);
    std::string ssh_takeover_sign(int64_t host_id, const std::string& key_blob, const std::string& data,
                                  uint32_t flags);
    std::string ssh_takeover_password(int64_t host_id);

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

    // Account password vault
    nlohmann::json list_password_entries(bool include_denied = true);
    nlohmann::json get_password_entry(int64_t id);
    nlohmann::json create_password_entry(const nlohmann::json& params);
    nlohmann::json update_password_entry(int64_t id, const nlohmann::json& params);
    nlohmann::json delete_password_entry(int64_t id);
    nlohmann::json reveal_password_entry(int64_t id, const std::string& master_password);
    nlohmann::json get_password_entry_secret_for_mcp(int64_t id);
    std::string password_entry_auth_policy(int64_t id);
    void record_password_access_event(int64_t entry_id, const std::string& event, const std::string& risk_level = "high");
    nlohmann::json list_password_access_events(int64_t entry_id, int limit);
    nlohmann::json list_password_groups();
    nlohmann::json create_password_group(const nlohmann::json& params);
    nlohmann::json rename_password_group(int64_t id, const nlohmann::json& params);
    nlohmann::json delete_password_group(int64_t id);
    nlohmann::json assign_password_entries_to_group(int64_t group_id, const nlohmann::json& params);

    // Host groups
    nlohmann::json list_host_groups();
    nlohmann::json create_host_group(const nlohmann::json& params);
    nlohmann::json rename_host_group(int64_t id, const nlohmann::json& params);
    nlohmann::json delete_host_group(int64_t id);
    nlohmann::json assign_hosts_to_group(int64_t group_id, const nlohmann::json& params);
    // Bulk-sets jump_host_id for every host in a group (null clears it -> direct).
    nlohmann::json set_group_jump_host(int64_t group_id, const nlohmann::json& params);

    // Three-layer security policy (global -> host group -> device/host) for MCP approval modes.
    SecurityPolicyModes effective_security_policy(const std::optional<int64_t>& host_id = std::nullopt);
    // Effective system ssh takeover policy (allow / deny / approve) for a host, inherited global -> group -> host.
    std::string effective_ssh_takeover_policy(const std::optional<int64_t>& host_id = std::nullopt);
    nlohmann::json get_security_policies();
    nlohmann::json save_global_security_policy(const nlohmann::json& params);
    nlohmann::json save_group_security_policy(int64_t group_id, const nlohmann::json& params);
    nlohmann::json save_host_security_policy(int64_t host_id, const nlohmann::json& params);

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
    // Records the MCP creator fingerprint hash (encrypted at rest) on a port forward rule.
    void set_port_forward_creator(int64_t id, const std::string& creator_fingerprint_hash);
    // Deletes a port forward only when the caller's fingerprint hash matches the recorded MCP creator.
    nlohmann::json delete_mcp_port_forward(int64_t id, const std::string& creator_fingerprint_hash);

    // LLM configuration + security pre-review + terminal assistant.
    nlohmann::json ai_get_config();
    nlohmann::json ai_save_config(const nlohmann::json& params);
    nlohmann::json ai_test_connection();
    using AiToolExecutor = std::function<nlohmann::json(const std::string& name, const nlohmann::json& arguments,
                                                         bool auto_approved_by_review)>;
    nlohmann::json ai_chat(const nlohmann::json& params, const AiToolExecutor& tool_executor = {});
    nlohmann::json ai_review(const nlohmann::json& params);

    // Audit: operation activity log + sanitized/encrypted request audit log.
    nlohmann::json list_audit(int limit);
    void record_request_log(RequestLogEntry entry);
    nlohmann::json list_request_log(int limit);

private:
    void require_unlocked() const;
    std::string biometric_keychain_account() const;
    std::string biometric_keychain_path() const;
    bool refresh_biometric_keychain_locked();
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
    ProxyRow load_proxy(int64_t id);
    nlohmann::json proxy_to_json(const ProxyRow& proxy);
    ProxyEndpoint proxy_endpoint_from_row(const ProxyRow& proxy);
    ProxyEndpoint effective_proxy_endpoint_for_host_row_locked(const HostRow& host);
    void remap_address_proxy_references_locked(int64_t proxy_id, std::optional<int64_t> to_id);
    PasswordEntryRow load_password_entry(int64_t id);
    nlohmann::json password_entry_full_json(const PasswordEntryRow& entry);
    PasswordGroupRow load_password_group(int64_t id);
    std::vector<PasswordGroupRow> list_password_group_rows();
    void migrate_password_categories_locked();
    void migrate_manual_connect_history_locked();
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
    std::vector<HostCredentials> jump_credentials_for_target_row(const HostRow& target);
    void remap_address_jump_references_locked(int64_t from_id, std::optional<int64_t> to_id);
    nlohmann::json jump_hop_json(const HostRow& hop);
    // Merges hosts sharing the same non-empty mac_address. keep_current=true keeps host_id as the
    // survivor (host edit); false keeps the oldest host (create/import). Returns survivor id + merged list.
    nlohmann::json merge_hosts_by_mac_locked(int64_t host_id, bool keep_current);

    void insert_request_log_locked(const RequestLogEntry& entry);
    void flush_pending_request_logs_locked();
    AiConfig load_ai_config_locked();

    // Periodic host liveness probing (sweeper thread; network I/O happens outside mu_).
    void probe_hosts_cycle();
    bool host_probe_enabled_locked() const;
    bool use_system_proxy_locked() const;
    ProxyEndpoint proxy_endpoint_for_host_locked(const std::string& host);
    bool apply_host_probe_result_locked(int64_t id, const std::string& address, int expected_port,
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

} // namespace keybox
