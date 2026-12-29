#pragma once

#include <nlohmann/json.hpp>

#include <cstddef>
#include <string>
#include <string_view>

namespace keybox::redact {

// True when a JSON/query key is considered secret or credential-bearing.
bool sensitive_key(std::string_view key);

// Redacts common credential patterns in free-form text (commands, error messages, YAML/JSON snippets).
std::string text(std::string_view input, size_t max_len = 1024);

// Recursively redacts sensitive keys/values and truncates oversized JSON request payloads.
nlohmann::json json_value(const nlohmann::json& value, size_t max_string = 512, int depth = 0);

std::string truncate_utf8(const std::string& input, size_t max_len);

} // namespace keybox::redact
