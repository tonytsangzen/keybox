#include "redact.h"

#include <algorithm>
#include <cctype>
#include <regex>
#include <string>
#include <vector>

namespace keybox::redact {
namespace {

constexpr size_t kMaxJsonKeys = 80;
constexpr size_t kMaxJsonItems = 60;
constexpr int kMaxJsonDepth = 12;

std::string normalize_key(std::string_view key) {
    std::string out;
    out.reserve(key.size());
    for (unsigned char c : key) {
        if (std::isalnum(c)) out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

std::string redact_pem_blocks(std::string input) {
    const std::string begin_marker = "-----BEGIN ";
    const std::string private_marker = "PRIVATE KEY-----";
    size_t pos = 0;
    while ((pos = input.find(begin_marker, pos)) != std::string::npos) {
        const size_t line_end = input.find('\n', pos);
        const size_t private_pos = input.find(private_marker, pos);
        if (private_pos == std::string::npos || (line_end != std::string::npos && private_pos > line_end)) {
            pos += begin_marker.size();
            continue;
        }
        const size_t end_pos = input.find("-----END ", private_pos);
        size_t replace_end = input.size();
        if (end_pos != std::string::npos) {
            const size_t end_line = input.find('\n', end_pos);
            replace_end = end_line == std::string::npos ? input.size() : end_line + 1;
        }
        const bool had_newline = replace_end > 0 && input[replace_end - 1] == '\n';
        input.replace(pos, replace_end - pos, had_newline ? "[REDACTED PRIVATE KEY]\n" : "[REDACTED PRIVATE KEY]");
        pos += 25;
    }
    return input;
}

std::string redact_yaml_lines(const std::string& input) {
    static const std::regex key_re(R"RE(^\s*(?:-\s*)?["']?([A-Za-z0-9_.-]+)["']?\s*:)RE");
    std::string out;
    out.reserve(input.size() + 16);
    size_t start = 0;
    while (start <= input.size()) {
        size_t end = input.find('\n', start);
        const bool has_newline = end != std::string::npos;
        std::string line = has_newline ? input.substr(start, end - start) : input.substr(start);
        const auto first = line.find_first_not_of(" \t\r");
        const bool looks_like_json = first != std::string::npos && (line[first] == '{' || line[first] == '[');
        if (!looks_like_json) {
            std::smatch match;
            if (std::regex_search(line, match, key_re) && sensitive_key(match[1].str())) {
                line = match.prefix().str() + match[0].str() + " [REDACTED]";
            }
        }
        out += line;
        if (!has_newline) break;
        out.push_back('\n');
        start = end + 1;
        if (start == input.size()) break;
    }
    return out;
}

void apply_regex(std::string& s, const std::regex& re, const char* replacement) {
    s = std::regex_replace(s, re, replacement);
}

} // namespace

bool sensitive_key(std::string_view key) {
    const std::string norm = normalize_key(key);
    if (norm.empty()) return false;
    if (norm == "key" || norm == "pwd" || norm == "pass" || norm == "auth" || norm == "authorization" ||
        norm == "credential" || norm == "credentials" || norm == "cookie" || norm == "env") {
        return true;
    }
    static const char* const kTokens[] = {
        "password", "passwd", "passphrase", "secret", "token", "privatekey", "privateblob",
        "apikey", "accesskey", "pollsecret", "fingerprint", "credential", "clientkey", "approvalkey", "attestation",
        "clientcertificatedata", "certificateauthoritydata",
    };
    for (const char* token : kTokens) {
        if (norm.find(token) != std::string::npos) return true;
    }
    return false;
}

std::string truncate_utf8(const std::string& input, size_t max_len) {
    static const std::string marker = "…[truncated]";
    if (input.size() <= max_len) return input;
    if (max_len <= marker.size()) return input.substr(0, max_len);
    size_t cut = max_len - marker.size();
    while (cut > 0 && (static_cast<unsigned char>(input[cut]) & 0xC0) == 0x80) --cut;
    return input.substr(0, cut) + marker;
}

std::string text(std::string_view input, size_t max_len) {
    std::string s(input);
    for (char& c : s) {
        if (c == '\0') c = ' ';
    }
    s = redact_pem_blocks(std::move(s));
    s = redact_yaml_lines(s);

    static const std::regex bearer_re(R"RE((\bBearer\s+)[A-Za-z0-9._~+/=-]+)RE", std::regex::icase);
    static const std::regex basic_re(R"RE((\bBasic\s+)[A-Za-z0-9+/=]+)RE", std::regex::icase);
    static const std::regex url_creds_re(R"RE(([A-Za-z][A-Za-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@)RE");
    static const std::regex curl_user_re(
        R"RE((\bcurl\b[^\n]*?\s(?:-u|--user)\s+)(?:"[^"]*"|'[^']*'|[^\s]+))RE", std::regex::icase);
    static const std::regex sshpass_re(
        R"RE((\bsshpass\b[^\n]*?\s-p\s*)(?:"[^"]*"|'[^']*'|[^\s]+))RE", std::regex::icase);
    static const std::regex cli_flag_re(
        R"RE((^|[\s;])(-{1,2}(?:password|passwd|passphrase|token|secret|api[-_]?key|access[-_]?key|private[-_]?key|sudo[-_]?password|poll[-_]?secret)(?:=|\s+))("[^"]*"|'[^']*'|[^\s,;&]+))RE",
        std::regex::icase);
    static const std::regex assignment_re(
        R"RE((\b(?:password|passwd|passphrase|secret|token|api[-_]?key|access[-_]?key|approval[-_]?key|auto[-_]?approval[-_]?key|private[-_]?key|sudo[-_]?password|poll[-_]?secret|fingerprint|authorization|cookie)\b["']?\s*[:=]\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s,;&}]+))RE",
        std::regex::icase);
    static const std::regex env_re(
        R"RE((\b[A-Za-z_][A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|KEY)[A-Za-z0-9_]*\s*=\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s,;&]+))RE",
        std::regex::icase);

    apply_regex(s, bearer_re, "$1[REDACTED]");
    apply_regex(s, basic_re, "$1[REDACTED]");
    apply_regex(s, url_creds_re, "$1$2:[REDACTED]@");
    apply_regex(s, curl_user_re, "$1[REDACTED]");
    apply_regex(s, sshpass_re, "$1[REDACTED]");
    apply_regex(s, cli_flag_re, "$1$2\"[REDACTED]\"");
    apply_regex(s, assignment_re, "$1\"[REDACTED]\"");
    apply_regex(s, env_re, "$1\"[REDACTED]\"");
    return truncate_utf8(s, max_len);
}

nlohmann::json json_value(const nlohmann::json& value, size_t max_string, int depth) {
    if (depth > kMaxJsonDepth) return "[TRUNCATED DEPTH]";
    if (value.is_object()) {
        nlohmann::json out = nlohmann::json::object();
        size_t count = 0;
        for (auto it = value.begin(); it != value.end(); ++it) {
            if (++count > kMaxJsonKeys) {
                out["_truncated_keys"] = value.size() - kMaxJsonKeys;
                break;
            }
            const std::string key = it.key();
            if (sensitive_key(key)) {
                out[key] = "[REDACTED]";
            } else {
                out[key] = json_value(it.value(), max_string, depth + 1);
            }
        }
        return out;
    }
    if (value.is_array()) {
        nlohmann::json out = nlohmann::json::array();
        size_t count = 0;
        for (const auto& item : value) {
            if (++count > kMaxJsonItems) {
                out.push_back("[TRUNCATED " + std::to_string(value.size() - kMaxJsonItems) + " ITEMS]");
                break;
            }
            out.push_back(json_value(item, max_string, depth + 1));
        }
        return out;
    }
    if (value.is_string()) {
        return text(value.get_ref<const std::string&>(), max_string);
    }
    return value;
}

} // namespace keybox::redact
