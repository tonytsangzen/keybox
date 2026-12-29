#pragma once

#include <nlohmann/json.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace keybox {

struct AiConfig {
    bool enabled = false;
    std::string base_url;
    std::string api_key;
    std::string model;
    double temperature = 0.2;
    int timeout_seconds = 60;
    bool security_review_enabled = true;

    bool configured() const { return !base_url.empty() && !model.empty(); }
};

struct AiToolCall {
    std::string id;
    std::string name;
    std::string arguments;
};

struct AiChatResult {
    std::string content;
    std::string model;
    int64_t latency_ms = 0;
    std::vector<AiToolCall> tool_calls;
};

// Allows HTTPS, and plaintext HTTP only for explicit loopback endpoints.
bool ai_base_url_allowed(const std::string& base_url);

// Minimal OpenAI-compatible Chat Completions client (POST <base_url>/chat/completions).
class AiClient {
public:
    static AiChatResult chat(const AiConfig& config, const std::string& system_prompt,
                             const nlohmann::json& messages, const nlohmann::json& tools = nlohmann::json());
};

} // namespace keybox
