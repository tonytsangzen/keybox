#pragma once

#include "core/service.h"

#include <memory>
#include <string>

namespace keybox {

// Default fixed loopback port for the dedicated MCP endpoint (overridable by --mcp-port / KEYBOX_MCP_PORT).
constexpr int kDefaultMcpPort = 17321;

class ApiServer {
public:
    ApiServer(Service& service, std::string token, std::string web_dir = "");
    ~ApiServer();
    ApiServer(const ApiServer&) = delete;
    ApiServer& operator=(const ApiServer&) = delete;

    // Binds the UI API to host:port and the MCP endpoint to host:mcp_port (0 picks a free port).
    // Returns the bound UI port, or throws.
    int bind(const std::string& host, int port, int mcp_port = kDefaultMcpPort);
    // Serves until stop() is called. Returns 0 on clean shutdown.
    int listen_after_bind();
    int mcp_port() const;
    void stop();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace keybox
