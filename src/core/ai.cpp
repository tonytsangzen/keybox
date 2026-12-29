#include "ai.h"

#include "crypto.h"
#include "error.h"
#include "redact.h"

#include <curl/curl.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <mutex>
#include <set>
#include <sstream>

namespace keybox {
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

bool ai_base_url_allowed_impl(const std::string& base_url) {
    std::string url = trim_copy(base_url);
    std::string lower = url;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (lower.rfind("https://", 0) == 0) return url.size() > 8;
    if (lower.rfind("http://", 0) != 0) return false;
    std::string authority = url.substr(7);
    const size_t end = authority.find_first_of("/?#");
    if (end != std::string::npos) authority.resize(end);
    if (authority.empty() || authority.find('@') != std::string::npos) return false;
    std::string host;
    if (authority.front() == '[') {
        const size_t close = authority.find(']');
        if (close == std::string::npos) return false;
        host = authority.substr(1, close - 1);
        const std::string rest = authority.substr(close + 1);
        if (!rest.empty() && (rest.front() != ':' || rest.size() == 1 ||
                              !std::all_of(rest.begin() + 1, rest.end(),
                                           [](unsigned char c) { return std::isdigit(c) != 0; }))) {
            return false;
        }
    } else {
        const size_t colon = authority.rfind(':');
        host = colon == std::string::npos ? authority : authority.substr(0, colon);
    }
    for (char& c : host) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return host == "127.0.0.1" || host == "localhost" || host == "::1";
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

std::string lower_ascii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

size_t find_ci(const std::string& haystack, const std::string& needle, size_t start = 0) {
    if (needle.empty() || start >= haystack.size()) return std::string::npos;
    const std::string lower_hay = lower_ascii(haystack);
    const std::string lower_needle = lower_ascii(needle);
    return lower_hay.find(lower_needle, start);
}

std::string xml_unescape(std::string value) {
    struct Pair { const char* from; const char* to; };
    static const Pair pairs[] = {{"&lt;", "<"}, {"&gt;", ">"}, {"&quot;", "\""}, {"&apos;", "'"}, {"&amp;", "&"}};
    for (const auto& p : pairs) {
        const std::string from = p.from;
        const std::string to = p.to;
        size_t pos = 0;
        while ((pos = value.find(from, pos)) != std::string::npos) {
            value.replace(pos, from.size(), to);
            pos += to.size();
        }
    }
    return value;
}

std::string trim_copy_text(const std::string& value) {
    size_t a = 0;
    while (a < value.size() && std::isspace(static_cast<unsigned char>(value[a]))) ++a;
    size_t b = value.size();
    while (b > a && std::isspace(static_cast<unsigned char>(value[b - 1]))) --b;
    return value.substr(a, b - a);
}

bool append_text_tool_call(const std::string& name_raw, const std::string& arguments_raw,
                           const std::set<std::string>& allowed, std::vector<AiToolCall>& out, size_t& seq) {
    const std::string name = trim_copy_text(name_raw);
    if (name.empty() || !allowed.count(name) || out.size() >= 32) return false;
    std::string arguments = trim_copy_text(arguments_raw);
    if (arguments.empty()) arguments = "{}";
    if (arguments.size() > 256 * 1024) return false;
    AiToolCall call;
    call.id = "call_text_" + std::to_string(++seq);
    call.name = name;
    call.arguments = std::move(arguments);
    out.push_back(std::move(call));
    return true;
}

bool append_calls_from_json(const nlohmann::json& value, const std::set<std::string>& allowed,
                            std::vector<AiToolCall>& out, size_t& seq) {
    bool added = false;
    if (value.is_array()) {
        for (const auto& item : value) added = append_calls_from_json(item, allowed, out, seq) || added;
        return added;
    }
    if (!value.is_object()) return false;
    if (value.contains("tool_calls") && value["tool_calls"].is_array()) {
        added = append_calls_from_json(value["tool_calls"], allowed, out, seq) || added;
        return added;
    }
    if (value.contains("function") && value["function"].is_object()) {
        const auto& fn = value["function"];
        const std::string name = fn.contains("name") && fn["name"].is_string() ? fn["name"].get<std::string>() : "";
        std::string args = "{}";
        if (fn.contains("arguments")) {
            if (fn["arguments"].is_string()) args = fn["arguments"].get<std::string>();
            else if (fn["arguments"].is_object() || fn["arguments"].is_array()) args = fn["arguments"].dump();
            else return false;
        } else if (value.contains("arguments") && (value["arguments"].is_string() || value["arguments"].is_object())) {
            args = value["arguments"].is_string() ? value["arguments"].get<std::string>() : value["arguments"].dump();
        }
        return append_text_tool_call(name, args, allowed, out, seq) || added;
    }
    std::string name;
    if (value.contains("name") && value["name"].is_string()) name = value["name"].get<std::string>();
    else if (value.contains("tool") && value["tool"].is_string()) name = value["tool"].get<std::string>();
    if (name.empty()) return false;
    const nlohmann::json* args_ptr = nullptr;
    for (const char* key : {"arguments", "args", "parameters", "input"}) {
        if (value.contains(key)) {
            args_ptr = &value[key];
            break;
        }
    }
    if (!args_ptr) return false;
    if (args_ptr->is_string()) return append_text_tool_call(name, args_ptr->get<std::string>(), allowed, out, seq);
    if (args_ptr->is_object() || args_ptr->is_array()) return append_text_tool_call(name, args_ptr->dump(), allowed, out, seq);
    return false;
}

std::string strip_reasoning_blocks(std::string content) {
    static const char* tags[] = {"think", "thinking", "reasoning", "thought"};
    for (const char* tag : tags) {
        const std::string open = std::string("<") + tag + ">";
        const std::string close = std::string("</") + tag + ">";
        while (true) {
            const size_t a = find_ci(content, open);
            if (a == std::string::npos) break;
            const size_t b = find_ci(content, close, a + open.size());
            if (b == std::string::npos) {
                content.erase(a);
                break;
            }
            content.erase(a, b + close.size() - a);
        }
    }
    return content;
}

bool extract_json_tag_calls(std::string& content, const char* tag, const std::set<std::string>& allowed,
                            std::vector<AiToolCall>& out, size_t& seq) {
    bool any = false;
    const std::string open = std::string("<") + tag;
    const std::string close = std::string("</") + tag + ">";
    size_t pos = 0;
    while (pos < content.size()) {
        const size_t a = find_ci(content, open, pos);
        if (a == std::string::npos) break;
        size_t tag_end = content.find('>', a + open.size());
        if (tag_end == std::string::npos) break;
        const size_t b = find_ci(content, close, tag_end + 1);
        if (b == std::string::npos) break;
        const std::string inner = trim_copy_text(content.substr(tag_end + 1, b - tag_end - 1));
        bool added = false;
        try {
            added = append_calls_from_json(nlohmann::json::parse(inner), allowed, out, seq);
        } catch (const std::exception&) {
            added = false;
        }
        if (added) {
            const size_t end = b + close.size();
            content.erase(a, end - a);
            pos = a;
            any = true;
        } else {
            pos = b + close.size();
        }
    }
    return any;
}

bool extract_cline_execute_command(std::string& content, const std::set<std::string>& allowed,
                                   std::vector<AiToolCall>& out, size_t& seq) {
    bool any = false;
    if (!allowed.count("execute_command")) return false;
    const std::string open = "<execute_command";
    const std::string close = "</execute_command>";
    size_t pos = 0;
    while (pos < content.size()) {
        const size_t a = find_ci(content, open, pos);
        if (a == std::string::npos) break;
        const size_t tag_end = content.find('>', a + open.size());
        if (tag_end == std::string::npos) break;
        const size_t b = find_ci(content, close, tag_end + 1);
        if (b == std::string::npos) break;
        std::string inner = content.substr(tag_end + 1, b - tag_end - 1);
        std::string command;
        const size_t cmd_a = find_ci(inner, "<command>");
        if (cmd_a != std::string::npos) {
            const size_t cmd_open_end = inner.find('>', cmd_a);
            const size_t cmd_b = find_ci(inner, "</command>", cmd_open_end == std::string::npos ? 0 : cmd_open_end + 1);
            if (cmd_open_end != std::string::npos && cmd_b != std::string::npos) {
                command = inner.substr(cmd_open_end + 1, cmd_b - cmd_open_end - 1);
            }
        }
        if (command.empty()) {
            size_t p = 0;
            while (p < inner.size() && std::isspace(static_cast<unsigned char>(inner[p]))) ++p;
            if (p < inner.size() && inner[p] != '<') command = inner;
        }
        command = trim_copy_text(xml_unescape(command));
        if (command.empty()) {
            pos = b + close.size();
            continue;
        }
        nlohmann::json args = {{"command", command}};
        if (append_text_tool_call("execute_command", args.dump(), allowed, out, seq)) {
            const size_t end = b + close.size();
            content.erase(a, end - a);
            pos = a;
            any = true;
        } else {
            pos = b + close.size();
        }
    }
    return any;
}

bool extract_invoke_xml_calls(std::string& content, const std::set<std::string>& allowed,
                              std::vector<AiToolCall>& out, size_t& seq) {
    bool any = false;
    size_t pos = 0;
    while (pos < content.size()) {
        const size_t a = find_ci(content, "<invoke", pos);
        if (a == std::string::npos) break;
        const size_t tag_end = content.find('>', a + 7);
        if (tag_end == std::string::npos) break;
        const size_t b = find_ci(content, "</invoke>", tag_end + 1);
        if (b == std::string::npos) break;
        const std::string open_tag = content.substr(a, tag_end - a + 1);
        std::string name;
        const size_t npos = find_ci(open_tag, "name");
        if (npos != std::string::npos) {
            const size_t eq = open_tag.find('=', npos);
            if (eq != std::string::npos) {
                size_t q = eq + 1;
                while (q < open_tag.size() && std::isspace(static_cast<unsigned char>(open_tag[q]))) ++q;
                if (q < open_tag.size() && (open_tag[q] == '"' || open_tag[q] == '\'')) {
                    const char quote = open_tag[q++];
                    const size_t end_q = open_tag.find(quote, q);
                    if (end_q != std::string::npos) name = open_tag.substr(q, end_q - q);
                } else {
                    size_t end_q = q;
                    while (end_q < open_tag.size() && !std::isspace(static_cast<unsigned char>(open_tag[end_q])) && open_tag[end_q] != '>') ++end_q;
                    name = open_tag.substr(q, end_q - q);
                }
            }
        }
        const std::string inner = content.substr(tag_end + 1, b - tag_end - 1);
        nlohmann::json args = nlohmann::json::object();
        size_t ipos = 0;
        while (ipos < inner.size()) {
            const size_t pa = find_ci(inner, "<parameter", ipos);
            if (pa == std::string::npos) break;
            const size_t pe = inner.find('>', pa + 10);
            if (pe == std::string::npos) break;
            const size_t pb = find_ci(inner, "</parameter>", pe + 1);
            if (pb == std::string::npos) break;
            const std::string ptag = inner.substr(pa, pe - pa + 1);
            std::string pname;
            const size_t pn = find_ci(ptag, "name");
            if (pn != std::string::npos) {
                const size_t eq = ptag.find('=', pn);
                if (eq != std::string::npos) {
                    size_t q = eq + 1;
                    while (q < ptag.size() && std::isspace(static_cast<unsigned char>(ptag[q]))) ++q;
                    if (q < ptag.size() && (ptag[q] == '"' || ptag[q] == '\'')) {
                        const char quote = ptag[q++];
                        const size_t end_q = ptag.find(quote, q);
                        if (end_q != std::string::npos) pname = ptag.substr(q, end_q - q);
                    }
                }
            }
            if (!pname.empty()) {
                std::string pval = xml_unescape(inner.substr(pe + 1, pb - pe - 1));
                pval = trim_copy_text(pval);
                // Keep numeric parameters typed for tools such as execute_command.
                if (pname == "timeout_seconds" || pname == "max_output_bytes") {
                    try {
                        size_t used = 0;
                        long long num = std::stoll(pval, &used);
                        if (used == pval.size()) args[pname] = num;
                        else args[pname] = pval;
                    } catch (const std::exception&) {
                        args[pname] = pval;
                    }
                } else {
                    args[pname] = pval;
                }
            }
            ipos = pb + 12;
        }
        if (append_text_tool_call(name, args.dump(), allowed, out, seq)) {
            const size_t end = b + 9;
            content.erase(a, end - a);
            pos = a;
            any = true;
        } else {
            pos = b + 9;
        }
    }
    return any;
}

bool extract_fenced_json_calls(std::string& content, const std::set<std::string>& allowed,
                               std::vector<AiToolCall>& out, size_t& seq) {
    bool any = false;
    size_t pos = 0;
    while (pos < content.size()) {
        const size_t fence = content.find("```", pos);
        if (fence == std::string::npos) break;
        const size_t line_end = content.find('\n', fence + 3);
        if (line_end == std::string::npos) break;
        const std::string info = trim_copy_text(content.substr(fence + 3, line_end - fence - 3));
        const std::string info_lower = lower_ascii(info);
        const size_t close = content.find("```", line_end + 1);
        if (close == std::string::npos) break;
        bool parse_as_tool = info_lower.find("json") != std::string::npos || info_lower.find("tool") != std::string::npos;
        if (!parse_as_tool) {
            pos = close + 3;
            continue;
        }
        const std::string block = trim_copy_text(content.substr(line_end + 1, close - line_end - 1));
        std::vector<AiToolCall> tmp;
        size_t tmp_seq = seq;
        bool added = false;
        try {
            added = append_calls_from_json(nlohmann::json::parse(block), allowed, tmp, tmp_seq);
        } catch (const std::exception&) {
            added = false;
        }
        if (added) {
            out.insert(out.end(), tmp.begin(), tmp.end());
            seq = tmp_seq;
            const size_t end = close + 3;
            content.erase(fence, end - fence);
            pos = fence;
            any = true;
        } else {
            pos = close + 3;
        }
    }
    return any;
}

void parse_text_tool_calls(std::string& content, const std::set<std::string>& allowed,
                           std::vector<AiToolCall>& out, size_t& seq) {
    if (allowed.empty()) return;
    extract_json_tag_calls(content, "tool_call", allowed, out, seq);
    extract_json_tag_calls(content, "function_call", allowed, out, seq);
    extract_cline_execute_command(content, allowed, out, seq);
    extract_invoke_xml_calls(content, allowed, out, seq);
    extract_fenced_json_calls(content, allowed, out, seq);
    // Whole-response JSON tool call, e.g. {"name":"execute_command","arguments":{...}}
    std::string trimmed = trim_copy_text(content);
    if (!trimmed.empty() && trimmed.front() == '{' && trimmed.back() == '}') {
        try {
            nlohmann::json parsed = nlohmann::json::parse(trimmed);
            std::vector<AiToolCall> tmp;
            size_t tmp_seq = seq;
            if (append_calls_from_json(parsed, allowed, tmp, tmp_seq)) {
                out.insert(out.end(), tmp.begin(), tmp.end());
                seq = tmp_seq;
                content.clear();
            }
        } catch (const std::exception&) {
        }
    }
}

} // namespace

bool ai_base_url_allowed(const std::string& base_url) {
    return ai_base_url_allowed_impl(base_url);
}

AiChatResult AiClient::chat(const AiConfig& config, const std::string& system_prompt, const nlohmann::json& messages,
                            const nlohmann::json& tools) {
    if (!config.configured()) throw Error("ai_not_configured", "尚未配置大模型的 Base URL 与模型名称", 409);
    if (!ai_base_url_allowed(config.base_url)) {
        throw Error("ai_insecure_transport",
                    "大模型 Base URL 除本机回环地址外必须使用 HTTPS；已拒绝明文发送 API Key、对话和终端上下文",
                    409);
    }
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
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "Keybox/1.0");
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
    std::string content = extract_choice_content(parsed);
    content = strip_reasoning_blocks(std::move(content));
    std::set<std::string> allowed_text_tools;
    if (tools.is_array()) {
        for (const auto& tool : tools) {
            if (!tool.is_object() || !tool.contains("function") || !tool["function"].is_object()) continue;
            const auto& fn = tool["function"];
            if (fn.contains("name") && fn["name"].is_string()) allowed_text_tools.insert(fn["name"].get<std::string>());
        }
    }
    std::vector<AiToolCall> tool_calls;
    size_t native_idx = 0;
    auto add_native_call = [&](const std::string& name_raw, std::string arguments, const std::string& id_raw) {
        if (tool_calls.size() >= 32) return;
        const std::string name = trim_copy(name_raw);
        if (name.empty()) return;
        if (arguments.empty()) arguments = "{}";
        if (arguments.size() > 256 * 1024) return;
        AiToolCall call;
        call.id = !id_raw.empty() ? id_raw : "call_" + std::to_string(++native_idx);
        call.name = name;
        call.arguments = std::move(arguments);
        tool_calls.push_back(std::move(call));
        ++native_idx;
    };
    if (parsed.is_object() && parsed.contains("choices") && parsed["choices"].is_array() &&
        !parsed["choices"].empty() && parsed["choices"][0].is_object()) {
        const auto& choice = parsed["choices"][0];
        if (choice.contains("message") && choice["message"].is_object()) {
            const auto& msg = choice["message"];
            // Anthropic / gateway style content blocks: [{type:"text",...}, {type:"tool_use", name, input}]
            if (msg.contains("content") && msg["content"].is_array()) {
                for (const auto& part : msg["content"]) {
                    if (!part.is_object()) continue;
                    const std::string type = part.contains("type") && part["type"].is_string() ? part["type"].get<std::string>() : "";
                    if (type != "tool_use" && type != "function_call" && type != "tool_call") continue;
                    const std::string name = part.contains("name") && part["name"].is_string() ? part["name"].get<std::string>() : "";
                    if (name.empty() || (!allowed_text_tools.empty() && !allowed_text_tools.count(name))) continue;
                    std::string args = "{}";
                    for (const char* key : {"input", "arguments", "args", "parameters"}) {
                        if (!part.contains(key)) continue;
                        if (part[key].is_string()) args = part[key].get<std::string>();
                        else if (part[key].is_object() || part[key].is_array()) args = part[key].dump();
                        break;
                    }
                    const std::string id = part.contains("id") && part["id"].is_string() ? part["id"].get<std::string>() : "";
                    add_native_call(name, args, id);
                }
            }
            // OpenAI legacy function_call field.
            if (msg.contains("function_call") && msg["function_call"].is_object()) {
                const auto& fn = msg["function_call"];
                const std::string name = fn.contains("name") && fn["name"].is_string() ? fn["name"].get<std::string>() : "";
                std::string args = "{}";
                if (fn.contains("arguments")) {
                    if (fn["arguments"].is_string()) args = fn["arguments"].get<std::string>();
                    else if (fn["arguments"].is_object() || fn["arguments"].is_array()) args = fn["arguments"].dump();
                }
                add_native_call(name, args, "");
            }
            // OpenAI native tool_calls.
            if (msg.contains("tool_calls") && msg["tool_calls"].is_array()) {
                for (const auto& item : msg["tool_calls"]) {
                    if (!item.is_object()) continue;
                    const auto& fn = item.contains("function") && item["function"].is_object() ? item["function"] : nlohmann::json::object();
                    const std::string name = fn.contains("name") && fn["name"].is_string() ? fn["name"].get<std::string>() : "";
                    if (name.empty()) continue;
                    std::string arguments;
                    if (fn.contains("arguments")) {
                        if (fn["arguments"].is_string()) arguments = fn["arguments"].get<std::string>();
                        else if (fn["arguments"].is_object() || fn["arguments"].is_array()) arguments = fn["arguments"].dump();
                    }
                    const std::string id = item.contains("id") && item["id"].is_string() ? item["id"].get<std::string>() : "";
                    add_native_call(name, arguments, id);
                }
            }
        }
    }
    if (tool_calls.empty() && !allowed_text_tools.empty()) {
        size_t text_seq = 0;
        parse_text_tool_calls(content, allowed_text_tools, tool_calls, text_seq);
    }
    content = trim_copy(content);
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

} // namespace keybox
