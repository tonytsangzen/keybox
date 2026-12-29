#pragma once

#include <nlohmann/json.hpp>

#include <string>
#include <vector>

namespace keybox::kubeconfig {

struct ContextSummary {
    std::string name;
    std::string cluster;
    std::string server;
    bool current = false;
};

struct Summary {
    bool valid = false;
    std::string current_context;
    std::string current_cluster;
    std::string current_server; // server of the current context's cluster (falls back to first server)
    int clusters = 0;
    int contexts = 0;
    int users = 0;
    std::vector<std::string> servers;
    std::vector<ContextSummary> context_details;
};

// Lightweight kubeconfig summary for YAML or JSON kubeconfig content. It intentionally does not
// interpret credentials; only structure (apiVersion / clusters / contexts / users / current-context).
Summary summarize(const std::string& content);

// Structured kubeconfig document used by the entry editor (all fields, including credentials).
struct Document {
    bool valid = false;
    bool is_json = false;
    nlohmann::json data = nlohmann::json::object();
};

// Parses a YAML or JSON kubeconfig into a JSON tree (mappings / sequences / scalars).
Document parse_document(const std::string& content);
// Serializes an edited JSON tree back to YAML or JSON kubeconfig text.
std::string serialize_document(const nlohmann::json& data, bool as_json);

} // namespace keybox::kubeconfig
