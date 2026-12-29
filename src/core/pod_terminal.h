#pragma once

#include "service.h"
#include "ssh_client.h"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <memory>
#include <string>

namespace keybox::podterm {

// Built-in terminal sessions for Pods: runs `kubectl exec -it` on a local PTY and streams it to xterm.js
// with the same SSE protocol as SSH terminal sessions.
class PodTerminalManager {
public:
    PodTerminalManager(Service& service, sshclient::SshClientManager& ssh);
    ~PodTerminalManager();
    PodTerminalManager(const PodTerminalManager&) = delete;
    PodTerminalManager& operator=(const PodTerminalManager&) = delete;

    nlohmann::json create_session(int64_t kube_config_id, const nlohmann::json& params);
    nlohmann::json list_sessions();
    nlohmann::json get_session(const std::string& id);
    void close_session(const std::string& id);
    void close_sessions_for_cluster(int64_t kube_config_id);
    void close_all_sessions();

    uint64_t open_stream(const std::string& id);
    bool step_stream(uint64_t sub_id, sshclient::StreamSink& sink);
    void close_stream(uint64_t sub_id);
    void input(const std::string& id, const std::string& data);
    void resize(const std::string& id, int cols, int rows);

    void shutdown();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace keybox::podterm
