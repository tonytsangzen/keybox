#include "ai.h"

#include "crypto.h"
#include "error.h"
#include "redact.h"

#include <curl/curl.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <mutex>
#include <sstream>

namespace km {
namespace {

std::string trim_copy(std::string s) {
    auto not_space = [](unsigned char c) { return std::isspace(c) == 0; };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), not_space));
    s.erase(std::find_if(s.rbegin(), s.rend(), not_space).base(), s.end());
    return s;
}

bool ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string chat_completions_url(const std::string& base_url) {
    std::string url = trim_copy(base_url);
    while (!url.empty() && url.back() == '/') url.pop_back();
    if (ends_with(url, "/chat/completions")) return url;
    return url + "/chat/completions";
}

void ensure_curl_init() {
    static std::once_flag once;
    std::call_once(once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

size_t write_body_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* out = static_cast<std::string*>(userdata);
    const size_t total = size * nmemb;
    constexpr size_t kMaxResponseBytes = 4u * 1024u * 1024u;
    if (out->size() + total > kMaxResponseBytes) return 0;
    out->append(ptr, total);
    return total;
}

std::string extract_error_message(const std::string& body) {
    try {
        const auto parsed = nlohmann::json::parse(body);
        if (parsed.is_object() && parsed.contains("error")) {
            const auto& err = parsed["error"];
            if (err.is_string()) return err.get<std::string>();
            if (err.is_object()) {
                if (err.contains("message") && err["message"].is_string()) return err["message"].get<std::string>();
                if (err.contains("type") && err["type"].is_string()) return err["type"].get<std::string>();
            }
        }
    } catch (const std::exception&) {
    }
    return body;
}

std::string extract_choice_content(const nlohmann::json& response) {
    if (!response.is_object() || !response.contains("choices") || !response["choices"].is_array() ||
        response["choices"].empty()) {
        return {};
    }
    const auto& choice = response["choices"][0];
    if (!choice.is_object()) return {};
    if (choice.contains("message") && choice["message"].is_object()) {
        const auto& msg = choice["message"];
        if (msg.contains("content") && msg["content"].is_string()) return msg["content"].get<std::string>();
        if (msg.contains("content") && msg["content"].is_array()) {
            std::string text;
            for (const auto& part : msg["content"]) {
                if (part.is_string()) {
                    text += part.get<std::string>();
                } else if (part.is_object()) {
                    if (part.contains("text") && part["text"].is_string()) text += part["text"].get<std::string>();
                    else if (part.contains("content") && part["content"].is_string()) text += part["content"].get<std::string>();
                }
            }
            return text;
        }
    }
    if (choice.contains("text") && choice["text"].is_string()) return choice["text"].get<std::string>();
    return {};
}

} // namespace

AiChatResult AiClient::chat(const AiConfig& config, const std::string& system_prompt, const nlohmann::json& messages,
                            const nlohmann::json& tools) {
    if (!config.configured()) throw Error("ai_not_configured", "尚未配置大模型的 Base URL 与模型名称", 409);
    ensure_curl_init();

    nlohmann::json wire_messages = nlohmann::json::array();
    if (!system_prompt.empty()) wire_messages.push_back({{"role", "system"}, {"content", system_prompt}});
    if (messages.is_array()) {
        for (const auto& m : messages) wire_messages.push_back(m);
    }
    nlohmann::json request_body;
    request_body["model"] = config.model;
    request_body["messages"] = std::move(wire_messages);
    request_body["stream"] = false;
    request_body["temperature"] = std::clamp(config.temperature, 0.0, 2.0);
    if (tools.is_array() && !tools.empty()) {
        request_body["tools"] = tools;
        request_body["tool_choice"] = "auto";
    }
    std::string body = request_body.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);

    CURL* curl = curl_easy_init();
    if (!curl) throw Error("ai_request_failed", "无法初始化 HTTP 客户端", 500);
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    headers = curl_slist_append(headers, "Accept: application/json");
    headers = curl_slist_append(headers, "Expect:");
    std::string auth = config.api_key.empty() ? std::string() : ("Authorization: Bearer " + config.api_key);
    if (!auth.empty()) headers = curl_slist_append(headers, auth.c_str());

    std::string response;
    char errbuf[CURL_ERROR_SIZE] = {0};
    const long timeout = static_cast<long>(std::clamp(config.timeout_seconds, 5, 300));
    const std::string url = chat_completions_url(config.base_url);
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.data());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body.size()));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_body_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, std::min<long>(timeout, 15));
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "Keymaker/1.0");
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
#endif

    const auto started = std::chrono::steady_clock::now();
    const CURLcode rc = curl_easy_perform(curl);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    long http_status = 0;
    if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_status);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    crypto::secure_zero(auth);
    crypto::secure_zero(body);

    if (rc != CURLE_OK) {
        std::string msg = errbuf[0] ? std::string(errbuf) : std::string(curl_easy_strerror(rc));
        if (rc == CURLE_OPERATION_TIMEDOUT) msg = "请求超时（" + std::to_string(timeout) + " 秒）";
        throw Error("ai_request_failed", "大模型请求失败：" + redact::text(msg, 500), 502);
    }
    if (http_status < 200 || http_status >= 300) {
        std::string msg = extract_error_message(response);
        if (msg.empty()) msg = "HTTP " + std::to_string(http_status);
        throw Error("ai_request_failed", "大模型请求失败（HTTP " + std::to_string(http_status) + "）：" + redact::text(msg, 500), 502);
    }
    nlohmann::json parsed;
    try {
        parsed = nlohmann::json::parse(response);
    } catch (const std::exception&) {
        throw Error("ai_request_failed", "大模型返回了无法解析的响应", 502);
    }
    const std::string content = trim_copy(extract_choice_content(parsed));
    std::vector<AiToolCall> tool_calls;
    if (parsed.is_object() && parsed.contains("choices") && parsed["choices"].is_array() &&
        !parsed["choices"].empty() && parsed["choices"][0].is_object()) {
        const auto& choice = parsed["choices"][0];
        if (choice.contains("message") && choice["message"].is_object() && choice["message"].contains("tool_calls") &&
            choice["message"]["tool_calls"].is_array()) {
            size_t idx = 0;
            for (const auto& item : choice["message"]["tool_calls"]) {
                if (!item.is_object() || tool_calls.size() >= 16) continue;
                const auto& fn = item.contains("function") && item["function"].is_object() ? item["function"] : nlohmann::json::object();
                const std::string name = fn.contains("name") && fn["name"].is_string() ? trim_copy(fn["name"].get<std::string>()) : "";
                if (name.empty()) continue;
                std::string arguments;
                if (fn.contains("arguments")) {
                    if (fn["arguments"].is_string()) arguments = fn["arguments"].get<std::string>();
                    else if (fn["arguments"].is_object() || fn["arguments"].is_array()) arguments = fn["arguments"].dump();
                }
                if (arguments.empty()) arguments = "{}";
                if (arguments.size() > 64 * 1024) continue;
                AiToolCall call;
                call.id = item.contains("id") && item["id"].is_string() && !item["id"].get<std::string>().empty()
                              ? item["id"].get<std::string>()
                              : "call_" + std::to_string(idx + 1);
                call.name = name;
                call.arguments = std::move(arguments);
                tool_calls.push_back(std::move(call));
                ++idx;
            }
        }
    }
    if (content.empty() && tool_calls.empty()) {
        std::string msg = extract_error_message(response);
        if (msg.empty() || msg == response) msg = "响应中没有文本内容";
        throw Error("ai_request_failed", "大模型返回内容为空：" + redact::text(msg, 300), 502);
    }
    AiChatResult out;
    out.content = content;
    out.model = (parsed.is_object() && parsed.contains("model") && parsed["model"].is_string())
                    ? parsed["model"].get<std::string>()
                    : config.model;
    out.latency_ms = elapsed;
    out.tool_calls = std::move(tool_calls);
    return out;
}

} // namespace km
