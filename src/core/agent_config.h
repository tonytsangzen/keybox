#pragma once

#include <nlohmann/json.hpp>

#include <string>

namespace keybox::agent_config {

// Lists mainstream local MCP clients and whether each config already contains the Keybox endpoint.
nlohmann::json list_agents(const std::string& endpoint);

// Merges the Keybox MCP server entry into one agent's configuration file.
nlohmann::json inject_agent(const std::string& agent_id, const std::string& endpoint);

// Injects into every detected, injectable agent. Returns per-agent results plus aggregate counts.
nlohmann::json inject_detected(const std::string& endpoint);

} // namespace keybox::agent_config
