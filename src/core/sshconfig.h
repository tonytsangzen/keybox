#pragma once

#include <string>
#include <vector>

namespace keybox::sshconfig {

struct ConfigHost {
    std::string alias;
    std::string hostname;                 // HostName (tokens expanded) or alias
    int port = 22;
    std::string username;                 // User or the local username
    std::vector<std::string> identity_files; // absolute, lexically normalized, in config order
};

struct ConfigParseResult {
    bool exists = false;
    std::vector<ConfigHost> hosts;
};

struct KnownHost {
    std::string alias;    // "github.com" or "host:2222" / "[::1]:2222"
    std::string hostname; // host without brackets
    int port = 22;
};

std::string current_username();

// Parses an OpenSSH client config. Concrete Host aliases are returned in file
// order; wildcard / negated patterns and Match blocks are ignored. Include is
// followed relative to ssh_dir (or as an absolute path) with a depth limit.
ConfigParseResult parse_config(const std::string& config_path, const std::string& ssh_dir,
                                const std::string& home_dir, const std::string& local_user);

struct BindHostIdentity {
    std::string name;     // Keybox host name (preferred Host alias)
    std::string hostname; // address for HostName
    int port = 22;
    std::string username;
};

struct ConfigBindEntry {
    std::string host_name;
    std::string alias;  // Host pattern/alias that now carries the IdentityFile
    std::string action; // "added" | "updated" | "unchanged"
    int64_t host_id = 0;
};

struct ConfigBindResult {
    bool updated = false; // config file content was rewritten
    std::string path;     // path of the SSH config file
    std::vector<ConfigBindEntry> entries;
    std::vector<std::string> warnings;
};

// Updates an OpenSSH client config so the given hosts use identity_path:
//  - existing Host blocks matching the host name (or HostName/User/Port) get an IdentityFile line
//    added directly after the Host header (before previous identity lines), without touching other lines;
//  - otherwise a new Host block (HostName/User/Port/IdentityFile) is appended with a unique alias;
//  - symlinked or non-regular config files are never written and produce a warning.
ConfigBindResult bind_identity_in_config(const std::string& config_path, const std::string& ssh_dir,
                                         const std::vector<BindHostIdentity>& hosts, const std::string& identity_path,
                                         const std::string& home_dir, const std::string& local_user = "");

// System ssh takeover host binding: Host alias -> non-secret routing + Keybox agent / askpass hooks.
struct TakeoverHostIdentity {
    std::string name;     // Keybox host name (preferred Host alias)
    std::string hostname; // address for HostName
    int port = 22;
    std::string username;
    std::string auth_type = "key"; // "key" | "password"
    std::string agent_socket;      // Keybox agent socket path (key hosts)
    int64_t host_id = 0;
    bool ignore_known_hosts = false;
};

struct ConfigTakeoverResult {
    bool updated = false;
    std::string path;
    std::vector<ConfigBindEntry> entries;
    std::vector<std::string> warnings;
};

// Rewrites Keybox-managed takeover directives in an OpenSSH client config:
//  - enabled: each host block carries HostName/User/Port + non-secret auth routing
//    (IdentityAgent/IdentitiesOnly/PubkeyAuthentication/PreferredAuthentications) and no
//    IdentityFile; Keybox-managed lines are inserted right after the Host header;
//  - disabled: all Keybox-managed lines are removed;
//  - IdentityFile lines referencing any of removed_identity_paths are removed and any
//    IdentityFile inside a managed host block is removed (no key material references remain).
// Symlinked or non-regular config files are never written and produce a warning.
ConfigTakeoverResult apply_takeover_config(const std::string& config_path, const std::string& ssh_dir,
                                           const std::vector<TakeoverHostIdentity>& hosts,
                                           const std::vector<std::string>& removed_identity_paths, bool enabled,
                                           const std::string& home_dir, const std::string& local_user = "");

// Parses plain (non-hashed) known_hosts entries, preserving first-seen order.
std::vector<KnownHost> parse_known_hosts(const std::string& known_hosts_path);

} // namespace keybox::sshconfig
