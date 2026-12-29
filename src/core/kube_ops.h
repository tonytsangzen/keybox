#pragma once

#include "proc.h"
#include "service.h"
#include "ssh_client.h"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace keybox::kubeops {

struct ServerEndpoint {
    bool valid = false;
    std::string scheme; // http | https
    std::string host;   // hostname or IP without brackets
    int port = 0;
};

ServerEndpoint parse_server_url(const std::string& url);

struct RunOutcome {
    proc::Result proc;
    bool used_tunnel = false;
    int tunnel_local_port = 0;
    bool jump_configured = false;
    ProxyEndpoint proxy;
};

// Runs kubectl against a vaulted kubeconfig using a temporary 0600 kubeconfig file (always removed).
// When the cluster entry has a jump host configured, an internal local tunnel is opened through that
// SSH host chain and kubectl is pointed at 127.0.0.1:<port> with --tls-server-name preserving TLS checks.
RunOutcome run_kubectl(Service& service, sshclient::SshClientManager& ssh, int64_t kube_config_id,
                       const std::vector<std::string>& args, int timeout_ms, size_t max_output);

// Lists pods (all namespaces) as structured cards payload. Credentials/content never leave Keybox.
nlohmann::json list_pods(Service& service, sshclient::SshClientManager& ssh, int64_t kube_config_id,
                         int timeout_ms = 20000);

// Opens an interactive `kubectl exec` shell for a pod in the system terminal (same launch pattern as host connect).
nlohmann::json connect_pod(Service& service, sshclient::SshClientManager& ssh, int64_t kube_config_id,
                           const nlohmann::json& params);

// Stops the internal jump tunnel owned by a cluster entry.
void stop_config_tunnel(sshclient::SshClientManager& ssh, int64_t kube_config_id);

std::vector<std::string> build_pod_exec_args(const std::string& ns, const std::string& pod, const std::string& container);

// Builds the full kubectl argv (kubeconfig prefix + optional jump tunnel flags + tail args) for a pod session.
std::vector<std::string> build_session_args(Service& service, sshclient::SshClientManager& ssh, int64_t config_id,
                                            const nlohmann::json& meta, const std::string& content,
                                            const std::string& kubeconfig_path, const std::vector<std::string>& tail_args,
                                            RunOutcome& outcome);

} // namespace keybox::kubeops
