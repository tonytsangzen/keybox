#include "api.h"

#include "core/crypto.h"
#include "core/error.h"
#include "core/fsutil.h"
#include "core/kube_ops.h"
#include "core/mcp.h"
#include "core/pod_terminal.h"
#include "core/redact.h"
#include "core/ssh_client.h"
#include "embedded_assets.h"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <regex>
#include <unordered_set>
#include <filesystem>
#include <fstream>
#include <functional>
#include <optional>
#include <string>
#include <thread>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace km {
namespace {

using Request = httplib::Request;
using Response = httplib::Response;

constexpr const char* kIndexCsp =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

std::string lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool starts_with(const std::string& s, const char* prefix) {
    return s.rfind(prefix, 0) == 0;
}

bool ends_with(const std::string& s, const char* suffix) {
    size_t n = std::strlen(suffix);
    return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
}

void send_json(Response& res, int status, const json& body) {
    res.status = status;
    res.set_header("Cache-Control", "no-store");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_content(body.dump(-1, ' ', false, json::error_handler_t::replace), "application/json; charset=utf-8");
}

void send_error(Response& res, int status, const std::string& code, const std::string& message) {
    send_json(res, status, {{"ok", false}, {"error", {{"code", code}, {"message", message}}}});
}

json parse_body(const Request& req) {
    if (req.body.empty()) return json::object();
    json parsed;
    try {
        parsed = json::parse(req.body);
    } catch (const std::exception&) {
        throw Error("invalid_input", "请求体不是有效的 JSON", 400);
    }
    if (!parsed.is_object()) throw Error("invalid_input", "请求体必须为 JSON 对象", 400);
    return parsed;
}

std::string require_password(const json& body, const char* key = "password") {
    if (!body.contains(key) || !body[key].is_string()) throw Error("invalid_input", std::string("缺少字符串参数 ") + key, 400);
    return body[key].get<std::string>();
}

int64_t match_id(const Request& req, size_t index) {
    try {
        long long v = std::stoll(req.matches[index].str());
        if (v <= 0) throw std::out_of_range("id");
        return static_cast<int64_t>(v);
    } catch (...) {
        throw Error("invalid_input", "无效的资源 ID", 400);
    }
}

bool query_flag(const Request& req, const char* name) {
    if (!req.has_param(name)) return false;
    std::string v = req.get_param_value(name);
    return v == "1" || v == "true" || v == "yes";
}

using SteadyClock = std::chrono::steady_clock;

SteadyClock::time_point& request_start_time() {
    thread_local SteadyClock::time_point started = SteadyClock::now();
    return started;
}

bool is_terminal_data_path(const std::string& path) {
    static const std::regex re(R"(^/api/(?:ssh/sessions|kube/pod-sessions)/[^/]+/(?:input|resize|stream)$)");
    return std::regex_match(path, re);
}

bool is_quiet_poll_request(const Request& req) {
    if (req.method != "GET") return false;
    static const std::unordered_set<std::string> quiet = {
        "/api/status",
        "/api/keys",
        "/api/hosts",
        "/api/host-groups",
        "/api/port-forwards",
        "/api/ssh/scan",
        "/api/ssh/hosts/scan",
        "/api/ssh/sessions",
        "/api/kube/scan",
        "/api/kube/configs",
        "/api/kube/pod-sessions",
        "/api/audit",
        "/api/audit/requests",
        "/api/mcp/info",
        "/api/mcp/requests",
        "/api/mcp/grants",
        "/api/mcp/auto-rules",
        "/api/hosts/merge-requests",
        "/mcp/auth/status",
    };
    if (quiet.count(req.path)) return true;
    static const std::regex transfers_re(R"(^/api/ssh/sessions/[^/]+/transfers$)");
    return std::regex_match(req.path, transfers_re);
}

bool should_log_request(const Request& req, const Response& res) {
    const bool api_path = starts_with(req.path, "/api/");
    const bool mcp_path = req.path == "/mcp" || starts_with(req.path, "/mcp/");
    if (!api_path && !mcp_path) return false;
    if (is_terminal_data_path(req.path)) return false;
    if (res.status >= 0 && res.status < 400 && is_quiet_poll_request(req)) return false;
    return true;
}

std::string sanitize_query_params(const httplib::Params& params) {
    std::string out;
    for (const auto& kv : params) {
        if (!out.empty()) out += "&";
        const std::string key = redact::text(kv.first, 64);
        const std::string value = redact::sensitive_key(kv.first) ? "[REDACTED]" : redact::text(kv.second, 200);
        out += key + "=" + value;
        if (out.size() > 1024) {
            out = redact::truncate_utf8(out, 1024);
            break;
        }
    }
    return out;
}

std::string sanitize_parsed_payload(const json& parsed) {
    const json safe = redact::json_value(parsed, 500);
    const std::string dumped = safe.dump(-1, ' ', false, json::error_handler_t::replace);
    if (dumped.size() <= 4096) return dumped;
    json summary;
    summary["_truncated"] = true;
    summary["_bytes"] = dumped.size();
    summary["_preview"] = redact::truncate_utf8(dumped, 2000);
    return summary.dump(-1, ' ', false, json::error_handler_t::replace);
}

std::string sanitize_request_payload(const Request& req, const json* parsed) {
    if (parsed) return sanitize_parsed_payload(*parsed);
    const std::string content_type = lower_copy(req.get_header_value("Content-Type"));
    const bool streamed = req.path == "/api/ssh/uploads" || starts_with(content_type, "multipart/") ||
                          starts_with(content_type, "application/octet-stream");
    if (streamed) {
        json summary;
        summary["_streamed"] = true;
        if (req.has_header("Content-Length")) {
            try {
                summary["_bytes"] = std::stoll(req.get_header_value("Content-Length"));
            } catch (...) {
            }
        }
        summary["_note"] = "流式或二进制请求体已省略";
        return summary.dump();
    }
    if (req.body.empty()) return "";
    if (req.body.find('\0') != std::string::npos) {
        json summary;
        summary["_binary"] = true;
        summary["_bytes"] = req.body.size();
        return summary.dump();
    }
    if (req.body.size() > 4096) {
        json summary;
        summary["_truncated"] = true;
        summary["_bytes"] = req.body.size();
        summary["_note"] = "非 JSON 请求体过大，未记录正文";
        return summary.dump();
    }
    return json{{"_raw", redact::text(req.body, 2048)}}.dump(-1, ' ', false, json::error_handler_t::replace);
}

void append_mcp_details(const Request& req, const json* parsed, RequestLogEntry& entry) {
    if (req.path == "/mcp/auth/request") entry.operation = "auth.request";
    else if (req.path == "/mcp/auth/status") entry.operation = "auth.status";
    else if (req.path == "/mcp") entry.operation = "mcp";
    if (!parsed || !parsed->is_object()) return;

    auto pick_client = [&](const json& obj) {
        if (!obj.is_object()) return;
        const json* name = obj.contains("client_name") && obj["client_name"].is_string() ? &obj["client_name"] : nullptr;
        const json* version = obj.contains("client_version") && obj["client_version"].is_string() ? &obj["client_version"] : nullptr;
        if (!name && obj.contains("clientInfo") && obj["clientInfo"].is_object()) {
            const json& ci = obj["clientInfo"];
            if (ci.contains("name") && ci["name"].is_string()) name = &ci["name"];
            if (ci.contains("version") && ci["version"].is_string()) version = &ci["version"];
        }
        if (name) {
            std::string label = name->get<std::string>();
            if (version) label += " v" + version->get<std::string>();
            entry.client = redact::text(label, 160);
        }
    };

    pick_client(*parsed);
    if (req.path == "/mcp") {
        const std::string method = parsed->contains("method") && (*parsed)["method"].is_string()
                                       ? (*parsed)["method"].get<std::string>()
                                       : "";
        if (!method.empty()) entry.operation = redact::text(method, 120);
        if (parsed->contains("params") && (*parsed)["params"].is_object()) {
            const json& params = (*parsed)["params"];
            pick_client(params);
            if (params.contains("authorization") && params["authorization"].is_object()) pick_client(params["authorization"]);
            if (method == "tools/call" && params.contains("name") && params["name"].is_string()) {
                entry.operation = redact::text(method + " " + params["name"].get<std::string>(), 200);
            }
        }
    }
}

void extract_response_error(const Response& res, RequestLogEntry& entry) {
    if (res.body.empty() || res.body.size() > 65536) return;
    if (res.status < 400 && res.body.find("\"error\"") == std::string::npos) return;
    try {
        const json body = json::parse(res.body);
        if (!body.is_object() || !body.contains("error") || !body["error"].is_object()) return;
        const json& err = body["error"];
        if (err.contains("code")) {
            if (err["code"].is_string()) entry.error_code = err["code"].get<std::string>();
            else if (err["code"].is_number_integer()) entry.error_code = std::to_string(err["code"].get<int64_t>());
        }
        if (err.contains("message") && err["message"].is_string()) {
            entry.error_message = err["message"].get<std::string>();
        }
    } catch (const std::exception&) {
    }
}

bool host_header_ok(const std::string& raw_host) {
    std::string h = lower_copy(raw_host);
    if (h.empty()) return true; // non-browser clients (curl --http1.0 etc.)
    if (h.front() == '[') {
        size_t end = h.find(']');
        if (end == std::string::npos) return false;
        h = h.substr(0, end + 1);
    } else {
        size_t colon = h.find(':');
        if (colon != std::string::npos) h = h.substr(0, colon);
    }
    return h == "127.0.0.1" || h == "localhost" || h == "[::1]";
}

std::string mime_for_path(const std::string& path) {
    std::string ext = lower_copy(fs::path(path).extension().string());
    if (ext == ".html") return "text/html; charset=utf-8";
    if (ext == ".js" || ext == ".mjs") return "text/javascript; charset=utf-8";
    if (ext == ".css") return "text/css; charset=utf-8";
    if (ext == ".json") return "application/json; charset=utf-8";
    if (ext == ".svg") return "image/svg+xml";
    if (ext == ".png") return "image/png";
    if (ext == ".ico") return "image/x-icon";
    if (ext == ".woff2") return "font/woff2";
    if (ext == ".woff") return "font/woff";
    if (ext == ".ttf") return "font/ttf";
    if (ext == ".txt") return "text/plain; charset=utf-8";
    return "application/octet-stream";
}

struct ServedAsset {
    std::string bytes;
    std::string content_type;
    bool is_html = false;
};

std::optional<ServedAsset> load_disk_asset(const std::string& web_dir, const std::string& path) {
    std::string rel = path;
    while (!rel.empty() && rel.front() == '/') rel.erase(rel.begin());
    if (rel.empty()) rel = "index.html";
    if (rel.find("..") != std::string::npos) return std::nullopt;
    auto try_read = [&](const std::string& candidate) -> std::optional<ServedAsset> {
        std::string full = (fs::path(web_dir) / candidate).string();
        auto content = fsutil::read_text_file(full, 32u << 20);
        if (!content) return std::nullopt;
        ServedAsset a;
        a.bytes = std::move(*content);
        a.content_type = mime_for_path(candidate);
        a.is_html = ends_with(candidate, ".html");
        return a;
    };
    if (auto a = try_read(rel)) return a;
    bool has_ext = fs::path(rel).has_extension();
    if (!has_ext) return try_read("index.html");
    return std::nullopt;
}

} // namespace

std::string url_decode(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    auto hexval = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%' && i + 2 < in.size()) {
            int hi = hexval(in[i + 1]);
            int lo = hexval(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(in[i]);
    }
    return out;
}

struct ApiServer::Impl {
    Service& service;
    std::string token;
    std::string web_dir;
    httplib::Server svr;
    httplib::Server mcp_svr;
    std::thread mcp_thread;
    std::atomic<int> bound_mcp_port{0};
    sshclient::SshClientManager ssh;
    McpManager mcp;
    podterm::PodTerminalManager podterm;

    Impl(Service& svc, std::string tok, std::string dir)
        : service(svc), token(std::move(tok)), web_dir(std::move(dir)), ssh(svc), mcp(svc, ssh), podterm(svc, ssh) {}

    using Handler = std::function<json(const Request&)>;

    static httplib::Server::Handler wrap(Handler fn) {
        return [fn = std::move(fn)](const Request& req, Response& res) {
            try {
                json data = fn(req);
                send_json(res, 200, {{"ok", true}, {"data", std::move(data)}});
            } catch (const Error& e) {
                send_error(res, e.http_status, e.code, e.what());
            } catch (const json::exception& e) {
                send_error(res, 400, "invalid_input", std::string("请求数据格式错误: ") + e.what());
            } catch (const std::exception& e) {
                send_error(res, 500, "internal", e.what());
            }
        };
    }

    void log_request_audit(const Request& req, const Response& res, const char* source) {
        if (!should_log_request(req, res)) return;
        RequestLogEntry entry;
        entry.duration_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                   SteadyClock::now() - request_start_time())
                                                   .count());
        entry.status = res.status;
        entry.source = source;
        entry.method = req.method;
        entry.path = req.path;
        entry.query = sanitize_query_params(req.params);
        entry.client = req.get_header_value("User-Agent");

        json parsed_body;
        const json* parsed = nullptr;
        const std::string content_type = lower_copy(req.get_header_value("Content-Type"));
        const bool streamed = req.path == "/api/ssh/uploads" || starts_with(content_type, "multipart/") ||
                              starts_with(content_type, "application/octet-stream");
        if (!streamed && !req.body.empty() && req.body.size() <= 256 * 1024 && req.body.find('\0') == std::string::npos) {
            try {
                parsed_body = json::parse(req.body);
                if (parsed_body.is_object() || parsed_body.is_array()) parsed = &parsed_body;
            } catch (const std::exception&) {
            }
        }
        entry.payload = sanitize_request_payload(req, parsed);
        append_mcp_details(req, parsed, entry);
        extract_response_error(res, entry);
        try {
            service.record_request_log(std::move(entry));
        } catch (...) {
        }
    }

    void serve_static(const Request& req, Response& res) {
        if (req.method != "GET" && req.method != "HEAD") {
            send_error(res, 405, "method_not_allowed", "不支持的请求方法");
            return;
        }
        std::string path = req.path;
        if (path.find("..") != std::string::npos) {
            res.status = 404;
            return;
        }
        std::string body;
        std::string content_type;
        bool is_html = false;
        if (web_dir.empty()) {
            const assets::Asset* asset = assets::find_or_spa(path);
            if (!asset) {
                res.status = 404;
                res.set_content("Not Found", "text/plain; charset=utf-8");
                return;
            }
            body.assign(reinterpret_cast<const char*>(asset->data), asset->size);
            content_type = asset->content_type;
            is_html = ends_with(std::string(asset->path), ".html");
        } else {
            auto disk = load_disk_asset(web_dir, path);
            if (!disk) {
                res.status = 404;
                res.set_content("Not Found", "text/plain; charset=utf-8");
                return;
            }
            body = std::move(disk->bytes);
            content_type = disk->content_type;
            is_html = disk->is_html;
        }
        res.set_header("X-Content-Type-Options", "nosniff");
        res.set_header("Referrer-Policy", "no-referrer");
        if (is_html) {
            res.set_header("Content-Security-Policy", kIndexCsp);
            res.set_header("Cache-Control", "no-cache");
        } else {
            res.set_header("Cache-Control", "public, max-age=3600");
        }
        res.set_content(body, content_type);
    }

    json execute_terminal_tool(const json& target, const std::string& name, const json& args) {
        if (name != "execute_command") throw Error("unknown_tool", "未知终端工具：" + name, 404);
        if (!target.is_object()) throw Error("invalid_input", "缺少当前终端设备目标", 400);
        if (!args.is_object() || !args.contains("command") || !args["command"].is_string()) {
            throw Error("invalid_input", "缺少字符串参数 command", 400);
        }
        const std::string command = args["command"].get<std::string>();
        if (command.empty() || command.size() > 64 * 1024 || command.find('\0') != std::string::npos) {
            throw Error("invalid_input", "command 为空、过长或包含非法字符", 400);
        }
        int timeout_seconds = 30;
        if (args.contains("timeout_seconds") && !args["timeout_seconds"].is_null()) {
            if (!args["timeout_seconds"].is_number()) throw Error("invalid_input", "timeout_seconds 必须为数字", 400);
            timeout_seconds = std::clamp(static_cast<int>(args["timeout_seconds"].get<double>()), 1, 120);
        }
        const std::string kind = target.contains("kind") && target["kind"].is_string()
                                     ? [](std::string v) {
                                           for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                                           return v;
                                       }(target["kind"].get<std::string>())
                                     : "";
        auto valid_name = [](const std::string& v, size_t max_len, bool allow_dot) {
            if (v.empty() || v.size() > max_len) return false;
            auto alnum = [](unsigned char c) { return std::isalnum(c) != 0; };
            if (!alnum(static_cast<unsigned char>(v.front())) || !alnum(static_cast<unsigned char>(v.back()))) return false;
            for (unsigned char c : v) {
                if (alnum(c) || c == '-' || c == '_' || (allow_dot && c == '.')) continue;
                return false;
            }
            return true;
        };
        if (kind == "ssh") {
            if (!target.contains("host_id") || !target["host_id"].is_number_integer() ||
                target["host_id"].get<int64_t>() <= 0) {
                throw Error("invalid_input", "SSH 目标缺少有效 host_id", 400);
            }
            json out = ssh.exec_command(target["host_id"].get<int64_t>(), command, timeout_seconds * 1000, 64 * 1024, false);
            out["ok"] = !out.value("timed_out", false) && out["exit_code"].is_number_integer() &&
                        out["exit_code"].get<int>() == 0;
            return out;
        }
        if (kind == "pod") {
            if (!target.contains("cluster_id") || !target["cluster_id"].is_number_integer() ||
                target["cluster_id"].get<int64_t>() <= 0) {
                throw Error("invalid_input", "Pod 目标缺少有效 cluster_id", 400);
            }
            if (!target.contains("namespace") || !target["namespace"].is_string() ||
                !valid_name(target["namespace"].get<std::string>(), 63, false)) {
                throw Error("invalid_input", "Pod 目标缺少有效 namespace", 400);
            }
            if (!target.contains("pod") || !target["pod"].is_string() ||
                !valid_name(target["pod"].get<std::string>(), 253, true)) {
                throw Error("invalid_input", "Pod 目标缺少有效 pod", 400);
            }
            std::string container;
            if (target.contains("container") && !target["container"].is_null()) {
                if (!target["container"].is_string() || !valid_name(target["container"].get<std::string>(), 253, true)) {
                    throw Error("invalid_input", "Pod 目标 container 名称无效", 400);
                }
                container = target["container"].get<std::string>();
            }
            std::vector<std::string> kargs = {"exec", "-n", target["namespace"].get<std::string>()};
            if (!container.empty()) {
                kargs.push_back("-c");
                kargs.push_back(container);
            }
            kargs.push_back(target["pod"].get<std::string>());
            kargs.push_back("--");
            kargs.push_back("sh");
            kargs.push_back("-c");
            kargs.push_back(command);
            const kubeops::RunOutcome outcome =
                kubeops::run_kubectl(service, ssh, target["cluster_id"].get<int64_t>(), kargs, timeout_seconds * 1000, 64 * 1024);
            const proc::Result& cmd = outcome.proc;
            json out;
            out["ok"] = !cmd.timed_out && cmd.exit_code == 0;
            out["stdout"] = cmd.out;
            out["stderr"] = cmd.err;
            out["exit_code"] = cmd.timed_out ? json(nullptr) : json(cmd.exit_code);
            out["timed_out"] = cmd.timed_out;
            out["truncated"] = cmd.truncated;
            out["duration_ms"] = cmd.duration_ms;
            out["used_jump"] = outcome.used_tunnel;
            return out;
        }
        throw Error("invalid_input", "当前设备类型仅支持 ssh 或 pod", 400);
    }

    void setup() {
        // Streaming uploads use the content-reader API; other endpoints are still small JSON payloads.
        svr.set_payload_max_length(2ULL * 1024 * 1024 * 1024);
        svr.new_task_queue = [] { return new httplib::ThreadPool(32); };
        svr.set_pre_routing_handler([this](const Request& req, Response& res) {
            request_start_time() = SteadyClock::now();
            if (!host_header_ok(req.get_header_value("Host"))) {
                send_error(res, 403, "forbidden_host", "仅允许通过本机回环地址访问");
                return httplib::Server::HandlerResponse::Handled;
            }
            if (starts_with(req.path, "/api/")) {
                std::string provided = req.get_header_value("X-Keymaker-Token");
                if (!crypto::constant_time_equal(provided, token)) {
                    send_error(res, 401, "unauthorized", "缺少或无效的访问令牌");
                    return httplib::Server::HandlerResponse::Handled;
                }
                if (service.is_ui_locked()) {
                    const std::string& path = req.path;
                    const bool allowed = path == "/api/status" || path == "/api/ui/lock" || path == "/api/ui/unlock" ||
                                         path == "/api/ui/unlock-biometric" || path == "/api/vault/lock";
                    if (!allowed) {
                        send_error(res, 423, "ui_locked", "主界面已锁定，请先解锁主界面（已授权的 MCP 调用不受影响）");
                        return httplib::Server::HandlerResponse::Handled;
                    }
                }
            }
            return httplib::Server::HandlerResponse::Unhandled;
        });

        // ---- status & vault ----
        svr.Get("/api/status", wrap([this](const Request&) { return service.status(); }));
        svr.Post("/api/vault/setup", wrap([this](const Request& req) {
            return service.setup_vault(require_password(parse_body(req)));
        }));
        svr.Post("/api/vault/unlock", wrap([this](const Request& req) {
            return service.unlock_vault(require_password(parse_body(req)));
        }));
        svr.Post("/api/vault/unlock-biometric", wrap([this](const Request&) {
            return service.unlock_vault_biometric();
        }));
        svr.Post("/api/vault/biometric/enable", wrap([this](const Request&) {
            return service.vault_biometric_enable();
        }));
        svr.Post("/api/vault/biometric/disable", wrap([this](const Request&) {
            return service.vault_biometric_disable();
        }));
        svr.Post("/api/vault/lock", wrap([this](const Request&) {
            json locked = service.lock_vault();
            mcp.revoke_all();
            podterm.close_all_sessions();
            ssh.stop_all_forwards();
            ssh.close_all_sessions();
            return locked;
        }));
        svr.Post("/api/vault/change-password", wrap([this](const Request& req) {
            json body = parse_body(req);
            return service.change_master_password(require_password(body, "current_password"),
                                                  require_password(body, "new_password"));
        }));

        // ---- UI-only lock, auto-lock setting, biometric unlock ----
        svr.Post("/api/ui/lock", wrap([this](const Request&) { return service.lock_ui(); }));
        svr.Post("/api/ui/unlock", wrap([this](const Request& req) { return service.unlock_ui(require_password(parse_body(req))); }));
        svr.Post("/api/ui/unlock-biometric", wrap([this](const Request&) { return service.unlock_ui_biometric(); }));
        svr.Put("/api/ui/settings", wrap([this](const Request& req) { return service.set_auto_lock_seconds(parse_body(req)); }));

        // ---- keys ----
        svr.Get("/api/keys", wrap([this](const Request&) { return service.list_keys(); }));
        svr.Post("/api/keys", wrap([this](const Request& req) { return service.create_key(parse_body(req)); }));
        svr.Post(R"(/api/keys/(\d+)/passphrase)", wrap([this](const Request& req) {
            json body = parse_body(req);
            if (!body.contains("action") || !body["action"].is_string()) {
                throw Error("invalid_input", "缺少参数 action", 400);
            }
            return service.passphrase_action(match_id(req, 1), body["action"].get<std::string>(), body);
        }));
        svr.Post(R"(/api/keys/(\d+)/reveal-passphrase)", wrap([this](const Request& req) {
            return service.reveal_passphrase(match_id(req, 1));
        }));
        svr.Post(R"(/api/keys/(\d+)/rotate)", wrap([this](const Request& req) {
            return service.rotate_key(match_id(req, 1), parse_body(req));
        }));
        svr.Post(R"(/api/keys/(\d+)/revoke)", wrap([this](const Request& req) {
            json body = parse_body(req);
            bool remove = true;
            if (body.contains("remove_deployments") && !body["remove_deployments"].is_null()) {
                if (!body["remove_deployments"].is_boolean()) throw Error("invalid_input", "remove_deployments 必须为布尔值", 400);
                remove = body["remove_deployments"].get<bool>();
            }
            return service.revoke_key(match_id(req, 1), remove);
        }));
        svr.Post(R"(/api/keys/(\d+)/export)", wrap([this](const Request& req) {
            return service.export_key(match_id(req, 1), parse_body(req));
        }));
        svr.Delete(R"(/api/keys/(\d+)/deployments/(\d+))", wrap([this](const Request& req) {
            return service.remove_deployment(match_id(req, 1), match_id(req, 2), query_flag(req, "force"));
        }));
        svr.Get(R"(/api/keys/(\d+))", wrap([this](const Request& req) { return service.get_key(match_id(req, 1)); }));
        svr.Patch(R"(/api/keys/(\d+))", wrap([this](const Request& req) {
            return service.update_key(match_id(req, 1), parse_body(req));
        }));
        svr.Delete(R"(/api/keys/(\d+))", wrap([this](const Request& req) {
            return service.delete_key(match_id(req, 1), query_flag(req, "force"));
        }));

        // ---- ~/.ssh ----
        svr.Get("/api/ssh/scan", wrap([this](const Request&) { return service.scan_ssh_dir(); }));
        svr.Post("/api/ssh/import", wrap([this](const Request& req) { return service.import_keys(parse_body(req)); }));
        svr.Get("/api/ssh/hosts/scan", wrap([this](const Request&) { return service.scan_ssh_hosts(); }));
        svr.Post("/api/ssh/hosts/import", wrap([this](const Request& req) { return service.import_ssh_hosts(parse_body(req)); }));

        // ---- hosts ----
        svr.Get("/api/hosts", wrap([this](const Request&) { return service.list_hosts(); }));
        svr.Post("/api/hosts", wrap([this](const Request& req) { return service.create_host(parse_body(req)); }));
        svr.Post(R"(/api/hosts/(\d+)/reveal-password)", wrap([this](const Request& req) {
            return service.reveal_host_password(match_id(req, 1));
        }));
        svr.Get("/api/hosts/merge-requests", wrap([this](const Request&) { return service.list_host_merge_requests(); }));
        svr.Post(R"(/api/hosts/merge-requests/([A-Za-z0-9_-]+)/approve)", wrap([this](const Request& req) {
            json out = service.approve_host_merge_request(req.matches[1].str());
            if (out.contains("merged_ids") && out["merged_ids"].is_array()) {
                for (const auto& idv : out["merged_ids"]) {
                    if (idv.is_number_integer()) ssh.stop_forwards_for_host(idv.get<int64_t>());
                }
            }
            return out;
        }));
        svr.Post(R"(/api/hosts/merge-requests/([A-Za-z0-9_-]+)/dismiss)", wrap([this](const Request& req) {
            return service.dismiss_host_merge_request(req.matches[1].str());
        }));
        svr.Post(R"(/api/hosts/(\d+)/test)", wrap([this](const Request& req) {
            return service.test_host(match_id(req, 1));
        }));
        svr.Post(R"(/api/hosts/(\d+)/connect)", wrap([this](const Request& req) {
            return service.connect_host(match_id(req, 1), parse_body(req));
        }));
        svr.Get(R"(/api/hosts/(\d+))", wrap([this](const Request& req) {
            return service.get_host(match_id(req, 1));
        }));
        svr.Patch(R"(/api/hosts/(\d+))", wrap([this](const Request& req) {
            return service.update_host(match_id(req, 1), parse_body(req));
        }));
        svr.Delete(R"(/api/hosts/(\d+))", wrap([this](const Request& req) {
            const int64_t hid = match_id(req, 1);
            json out = service.delete_host(hid);
            ssh.stop_forwards_for_host(hid);
            return out;
        }));

        // ---- host groups ----
        svr.Post(R"(/api/hosts/(\d+)/deploy-key)", wrap([this](const Request& req) {
            const json body = parse_body(req);
            if (!body.contains("key_id") || !body["key_id"].is_number_integer()) {
                throw Error("invalid_input", "缺少密钥 ID", 400);
            }
            int64_t key_id = body["key_id"].get<int64_t>();
            std::string password;
            if (body.contains("password") && !body["password"].is_null()) {
                if (!body["password"].is_string()) throw Error("invalid_input", "登录密码必须为字符串", 400);
                password = body["password"].get<std::string>();
            }
            bool bind_host = false;
            if (body.contains("bind_host") && !body["bind_host"].is_null()) {
                if (!body["bind_host"].is_boolean()) throw Error("invalid_input", "bind_host 必须为布尔值", 400);
                bind_host = body["bind_host"].get<bool>();
            }
            return ssh.deploy_public_key(match_id(req, 1), key_id, password, bind_host);
        }));
        svr.Get("/api/host-groups", wrap([this](const Request&) { return service.list_host_groups(); }));
        svr.Post("/api/host-groups", wrap([this](const Request& req) {
            return service.create_host_group(parse_body(req));
        }));
        svr.Post(R"(/api/host-groups/(\d+)/hosts)", wrap([this](const Request& req) {
            return service.assign_hosts_to_group(match_id(req, 1), parse_body(req));
        }));
        svr.Post(R"(/api/host-groups/(\d+)/jump-host)", wrap([this](const Request& req) {
            return service.set_group_jump_host(match_id(req, 1), parse_body(req));
        }));
        svr.Patch(R"(/api/host-groups/(\d+))", wrap([this](const Request& req) {
            return service.rename_host_group(match_id(req, 1), parse_body(req));
        }));
        svr.Delete(R"(/api/host-groups/(\d+))", wrap([this](const Request& req) {
            return service.delete_host_group(match_id(req, 1));
        }));



        // ---- built-in SSH client ----
        svr.Post("/api/ssh/sessions", wrap([this](const Request& req) {
            return ssh.create_session(parse_body(req));
        }));
        svr.Post("/api/ssh/sessions/cancel", wrap([this](const Request& req) {
            const json body = parse_body(req);
            if (!body.contains("connect_id") || !body["connect_id"].is_string()) {
                throw Error("invalid_input", "缺少字符串参数 connect_id", 400);
            }
            const std::string id = body["connect_id"].get<std::string>();
            if (id.empty() || id.size() > 128) throw Error("invalid_input", "connect_id 参数无效", 400);
            return json{{"cancelled", ssh.cancel_connect(id)}};
        }));
        svr.Get("/api/ssh/sessions", wrap([this](const Request&) { return ssh.list_sessions(); }));
        svr.Get(R"(/api/ssh/sessions/([A-Za-z0-9_-]+)/stream)", [this](const Request& req, Response& res) {
            const std::string id = req.matches[1].str();
            uint64_t sub = 0;
            try {
                sub = ssh.open_stream(id);
            } catch (const Error& e) {
                send_error(res, e.http_status, e.code, e.what());
                return;
            } catch (const std::exception& e) {
                send_error(res, 500, "internal", e.what());
                return;
            }
            res.set_header("Cache-Control", "no-cache");
            res.set_header("X-Content-Type-Options", "nosniff");
            res.set_header("X-Accel-Buffering", "no");
            res.set_chunked_content_provider(
                "text/event-stream",
                [this, sub](size_t, httplib::DataSink& sink) {
                    sshclient::StreamSink out;
                    out.write = [&sink](const char* data, size_t len) { return sink.write(data, len); };
                    out.done = [&sink]() { sink.done(); };
                    return ssh.step_stream(sub, out);
                },
                [this, sub](bool) { ssh.close_stream(sub); });
        });
        svr.Post(R"(/api/ssh/sessions/([A-Za-z0-9_-]+)/input)", wrap([this](const Request& req) {
            const json body = parse_body(req);
            std::string b64 = body.value("data", "");
            std::string raw;
            try {
                raw = crypto::b64_decode(b64);
            } catch (const Error&) {
                throw Error("invalid_input", "终端输入不是有效的 base64 数据", 400);
            }
            ssh.input(req.matches[1].str(), raw);
            return json{{"accepted", true}};
        }));
        svr.Post(R"(/api/ssh/sessions/([A-Za-z0-9_-]+)/resize)", wrap([this](const Request& req) {
            const json body = parse_body(req);
            if (!body.contains("cols") || !body.contains("rows") || !body["cols"].is_number_integer() ||
                !body["rows"].is_number_integer()) {
                throw Error("invalid_input", "缺少终端尺寸参数 cols / rows", 400);
            }
            ssh.resize(req.matches[1].str(), body["cols"].get<int>(), body["rows"].get<int>());
            return json{{"resized", true}};
        }));
        svr.Get(R"(/api/ssh/sessions/([A-Za-z0-9_-]+)/files)", wrap([this](const Request& req) {
            std::string path = req.has_param("path") ? req.get_param_value("path") : "";
            return ssh.list_remote(req.matches[1].str(), path);
        }));
        svr.Post(R"(/api/ssh/sessions/([A-Za-z0-9_-]+)/files/mkdir)", wrap([this](const Request& req) {
            const json body = parse_body(req);
            if (!body.contains("path") || !body["path"].is_string()) {
                throw Error("invalid_input", "缺少目录路径", 400);
            }
            return ssh.make_remote_dir(req.matches[1].str(), body["path"].get<std::string>());
        }));
        svr.Post(R"(/api/ssh/sessions/([A-Za-z0-9_-]+)/transfers/upload)", wrap([this](const Request& req) {
            return ssh.start_upload(req.matches[1].str(), parse_body(req));
        }));
        svr.Post(R"(/api/ssh/sessions/([A-Za-z0-9_-]+)/transfers/download)", wrap([this](const Request& req) {
            return ssh.start_download(req.matches[1].str(), parse_body(req));
        }));
        svr.Get(R"(/api/ssh/sessions/([A-Za-z0-9_-]+)/transfers)", wrap([this](const Request& req) {
            return ssh.list_transfers(req.matches[1].str());
        }));
        svr.Post(R"(/api/ssh/sessions/([A-Za-z0-9_-]+)/transfers/([A-Za-z0-9_-]+)/cancel)", wrap([this](const Request& req) {
            return ssh.cancel_transfer(req.matches[1].str(), req.matches[2].str());
        }));
        svr.Delete(R"(/api/ssh/sessions/([A-Za-z0-9_-]+))", wrap([this](const Request& req) {
            ssh.close_session(req.matches[1].str());
            return json{{"closed", true}};
        }));
        svr.Get(R"(/api/ssh/sessions/([A-Za-z0-9_-]+))", wrap([this](const Request& req) {
            return ssh.get_session(req.matches[1].str());
        }));
        svr.Get("/api/ssh/local/files", wrap([this](const Request& req) {
            std::string path = req.has_param("path") ? req.get_param_value("path") : "";
            return ssh.list_local(path);
        }));
        svr.Post("/api/ssh/uploads", [this](const Request& req, Response& res, const httplib::ContentReader& reader) {
            std::string temp;
#ifndef _WIN32
            int fd = -1;
#else
            std::ofstream out;
#endif
            try {
                const std::string filename = url_decode(req.get_header_value("X-Keymaker-Filename"));
                if (filename.empty()) throw Error("invalid_input", "缺少上传文件名", 400);
                const std::string dir = ssh.upload_temp_dir();
                std::string dir_err;
                if (!fsutil::ensure_private_dir(dir, dir_err)) {
                    throw Error("io_error", "无法准备上传暂存目录", 500);
                }
                temp = fsutil::join_path(dir, "up-" + crypto::random_hex(12) + ".part");
#ifndef _WIN32
                fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (fd < 0) throw Error("io_error", "无法创建上传暂存文件", 500);
#else
                out.open(temp, std::ios::binary | std::ios::trunc);
                if (!out) throw Error("io_error", "无法创建上传暂存文件", 500);
#endif
                constexpr uint64_t kMaxStagedBytes = 4ULL * 1024 * 1024 * 1024;
                uint64_t total = 0;
                bool too_big = false;
                bool write_failed = false;
                bool read_ok = reader([&](const char* data, size_t len) -> bool {
                    if (total + len > kMaxStagedBytes) {
                        too_big = true;
                        return false;
                    }
#ifndef _WIN32
                    size_t off = 0;
                    while (off < len) {
                        ssize_t n = ::write(fd, data + off, len - off);
                        if (n < 0) {
                            if (errno == EINTR) continue;
                            write_failed = true;
                            return false;
                        }
                        off += static_cast<size_t>(n);
                    }
#else
                    out.write(data, static_cast<std::streamsize>(len));
                    if (!out) {
                        write_failed = true;
                        return false;
                    }
#endif
                    total += len;
                    return true;
                });
#ifndef _WIN32
                ::close(fd);
                fd = -1;
#else
                out.close();
#endif
                if (too_big) throw Error("payload_too_large", "上传文件超过 4GB 限制", 413);
                if (!read_ok || write_failed) throw Error("io_error", "上传数据接收失败", 500);
                json data = ssh.register_upload(filename, temp, total);
                temp.clear();
                send_json(res, 200, {{"ok", true}, {"data", data}});
            } catch (const Error& e) {
#ifndef _WIN32
                if (fd >= 0) ::close(fd);
#else
                if (out.is_open()) out.close();
#endif
                if (!temp.empty()) fsutil::remove_regular_file(temp);
                send_error(res, e.http_status, e.code, e.what());
            } catch (const std::exception& e) {
#ifndef _WIN32
                if (fd >= 0) ::close(fd);
#else
                if (out.is_open()) out.close();
#endif
                if (!temp.empty()) fsutil::remove_regular_file(temp);
                send_error(res, 500, "internal", e.what());
            }
        });

        // ---- ~/.kube directory integration ----
        svr.Get("/api/kube/scan", wrap([this](const Request&) { return service.scan_kube_dir(); }));
        svr.Get("/api/kube/configs", wrap([this](const Request&) { return service.list_kube_configs(); }));
        svr.Get(R"(/api/kube/configs/(\d+))", wrap([this](const Request& req) {
            return service.get_kube_config_detail(match_id(req, 1));
        }));
        svr.Post("/api/kube/configs/import", wrap([this](const Request& req) {
            return service.import_kube_configs(parse_body(req));
        }));
        svr.Post(R"(/api/kube/configs/(\d+)/export)", wrap([this](const Request& req) {
            return service.export_kube_config(match_id(req, 1), parse_body(req));
        }));
        svr.Patch(R"(/api/kube/configs/(\d+))", wrap([this](const Request& req) {
            const int64_t id = match_id(req, 1);
            json out = service.update_kube_config(id, parse_body(req));
            podterm.close_sessions_for_cluster(id);
            kubeops::stop_config_tunnel(ssh, id);
            return out;
        }));
        svr.Get(R"(/api/kube/configs/(\d+)/pods)", wrap([this](const Request& req) {
            return kubeops::list_pods(service, ssh, match_id(req, 1));
        }));
        svr.Post(R"(/api/kube/configs/(\d+)/pods/connect)", wrap([this](const Request& req) {
            return kubeops::connect_pod(service, ssh, match_id(req, 1), parse_body(req));
        }));
        svr.Post(R"(/api/kube/configs/(\d+)/pods/sessions)", wrap([this](const Request& req) {
            return podterm.create_session(match_id(req, 1), parse_body(req));
        }));
        svr.Get("/api/kube/pod-sessions", wrap([this](const Request&) { return podterm.list_sessions(); }));
        svr.Get(R"(/api/kube/pod-sessions/([A-Za-z0-9_-]+)/stream)", [this](const Request& req, Response& res) {
            const std::string id = req.matches[1].str();
            uint64_t sub = 0;
            try {
                sub = podterm.open_stream(id);
            } catch (const Error& e) {
                send_error(res, e.http_status, e.code, e.what());
                return;
            } catch (const std::exception& e) {
                send_error(res, 500, "internal", e.what());
                return;
            }
            res.set_header("Cache-Control", "no-cache");
            res.set_header("X-Content-Type-Options", "nosniff");
            res.set_header("X-Accel-Buffering", "no");
            res.set_chunked_content_provider(
                "text/event-stream",
                [this, sub](size_t, httplib::DataSink& sink) {
                    sshclient::StreamSink out;
                    out.write = [&sink](const char* data, size_t len) { return sink.write(data, len); };
                    out.done = [&sink]() { sink.done(); };
                    return podterm.step_stream(sub, out);
                },
                [this, sub](bool) { podterm.close_stream(sub); });
        });
        svr.Post(R"(/api/kube/pod-sessions/([A-Za-z0-9_-]+)/input)", wrap([this](const Request& req) {
            const json body = parse_body(req);
            std::string b64 = body.value("data", "");
            std::string raw;
            try {
                raw = crypto::b64_decode(b64);
            } catch (const Error&) {
                throw Error("invalid_input", "终端输入不是有效的 base64 数据", 400);
            }
            podterm.input(req.matches[1].str(), raw);
            return json{{"accepted", true}};
        }));
        svr.Post(R"(/api/kube/pod-sessions/([A-Za-z0-9_-]+)/resize)", wrap([this](const Request& req) {
            const json body = parse_body(req);
            if (!body.contains("cols") || !body.contains("rows") || !body["cols"].is_number_integer() ||
                !body["rows"].is_number_integer()) {
                throw Error("invalid_input", "缺少终端尺寸参数 cols / rows", 400);
            }
            podterm.resize(req.matches[1].str(), body["cols"].get<int>(), body["rows"].get<int>());
            return json{{"resized", true}};
        }));
        svr.Get(R"(/api/kube/pod-sessions/([A-Za-z0-9_-]+))", wrap([this](const Request& req) {
            return podterm.get_session(req.matches[1].str());
        }));
        svr.Delete(R"(/api/kube/pod-sessions/([A-Za-z0-9_-]+))", wrap([this](const Request& req) {
            podterm.close_session(req.matches[1].str());
            return json{{"closed", true}};
        }));
        svr.Delete(R"(/api/kube/configs/(\d+))", wrap([this](const Request& req) {
            const int64_t id = match_id(req, 1);
            podterm.close_sessions_for_cluster(id);
            kubeops::stop_config_tunnel(ssh, id);
            return service.delete_kube_config(id);
        }));

        // ---- SSH port forwarding ----
        svr.Get("/api/port-forwards", wrap([this](const Request&) {
            json out = service.list_port_forwards();
            for (auto& f : out["forwards"]) {
                f["runtime"] = ssh.forward_status(f["id"].get<int64_t>());
            }
            return out;
        }));
        svr.Post("/api/port-forwards", wrap([this](const Request& req) {
            json out = service.create_port_forward(parse_body(req));
            out["forward"]["runtime"] = ssh.forward_status(out["forward"]["id"].get<int64_t>());
            return out;
        }));
        svr.Post(R"(/api/port-forwards/(\d+)/start)", wrap([this](const Request& req) {
            const int64_t id = match_id(req, 1);
            json row = service.get_port_forward(id);
            return ssh.start_port_forward(row);
        }));
        svr.Post(R"(/api/port-forwards/(\d+)/stop)", wrap([this](const Request& req) {
            return ssh.stop_port_forward(match_id(req, 1));
        }));
        svr.Get(R"(/api/port-forwards/(\d+))", wrap([this](const Request& req) {
            const int64_t id = match_id(req, 1);
            json out = service.get_port_forward(id);
            out["runtime"] = ssh.forward_status(id);
            return out;
        }));
        svr.Patch(R"(/api/port-forwards/(\d+))", wrap([this](const Request& req) {
            const int64_t id = match_id(req, 1);
            ssh.stop_port_forward(id);
            json out = service.update_port_forward(id, parse_body(req));
            out["forward"]["runtime"] = ssh.forward_status(id);
            return out;
        }));
        svr.Delete(R"(/api/port-forwards/(\d+))", wrap([this](const Request& req) {
            const int64_t id = match_id(req, 1);
            ssh.stop_port_forward(id);
            return service.delete_port_forward(id);
        }));

        // ---- MCP management (UI session token protected; MCP endpoint itself runs on its own fixed port) ----
        svr.Get("/api/mcp/info", wrap([this](const Request&) { return mcp.info(); }));
        svr.Get("/api/mcp/requests", wrap([this](const Request&) { return mcp.list_pending_requests(); }));
        svr.Post(R"(/api/mcp/requests/([A-Za-z0-9_-]+)/approve)", wrap([this](const Request& req) {
            return mcp.approve_request(req.matches[1].str(), parse_body(req));
        }));
        svr.Post(R"(/api/mcp/requests/([A-Za-z0-9_-]+)/deny)", wrap([this](const Request& req) {
            return mcp.deny_request(req.matches[1].str());
        }));
        svr.Get("/api/mcp/grants", wrap([this](const Request&) { return mcp.list_grants(); }));
        svr.Delete(R"(/api/mcp/grants/([A-Za-z0-9_-]+))", wrap([this](const Request& req) {
            return mcp.revoke_grant(req.matches[1].str());
        }));
        svr.Get("/api/mcp/auto-rules", wrap([this](const Request&) { return mcp.list_auto_rules(); }));
        svr.Delete(R"(/api/mcp/auto-rules/([A-Za-z0-9_-]+))", wrap([this](const Request& req) {
            return mcp.revoke_auto_rule(req.matches[1].str());
        }));

        // ---- AI / LLM ----
        svr.Get("/api/ai/config", wrap([this](const Request&) { return service.ai_get_config(); }));
        svr.Put("/api/ai/config", wrap([this](const Request& req) { return service.ai_save_config(parse_body(req)); }));
        svr.Post("/api/ai/test", wrap([this](const Request&) { return service.ai_test_connection(); }));
        svr.Post("/api/ai/chat", wrap([this](const Request& req) {
            const json body = parse_body(req);
            const json target = body.is_object() && body.contains("terminal_tool") ? body["terminal_tool"] : json();
            return service.ai_chat(body, [this, target](const std::string& name, const json& args) {
                return execute_terminal_tool(target, name, args);
            });
        }));
        svr.Post("/api/ai/review", wrap([this](const Request& req) { return service.ai_review(parse_body(req)); }));

        // ---- audit ----
        svr.Get("/api/audit", wrap([this](const Request& req) {
            int limit = 100;
            if (req.has_param("limit")) {
                try {
                    limit = std::stoi(req.get_param_value("limit"));
                } catch (...) {
                    throw Error("invalid_input", "limit 参数无效", 400);
                }
            }
            return service.list_audit(limit);
        }));
        svr.Get("/api/audit/requests", wrap([this](const Request& req) {
            int limit = 200;
            if (req.has_param("limit")) {
                try {
                    limit = std::stoi(req.get_param_value("limit"));
                } catch (...) {
                    throw Error("invalid_input", "limit 参数无效", 400);
                }
            }
            return service.list_request_log(limit);
        }));

        // ---- API fallback ----
        svr.Get(R"(/api/.*)", [](const Request&, Response& res) {
            send_error(res, 404, "not_found", "接口不存在");
        });
        svr.Post(R"(/api/.*)", [](const Request&, Response& res) {
            send_error(res, 404, "not_found", "接口不存在");
        });
        svr.Put(R"(/api/.*)", [](const Request&, Response& res) {
            send_error(res, 404, "not_found", "接口不存在");
        });
        svr.Patch(R"(/api/.*)", [](const Request&, Response& res) {
            send_error(res, 404, "not_found", "接口不存在");
        });
        svr.Delete(R"(/api/.*)", [](const Request&, Response& res) {
            send_error(res, 404, "not_found", "接口不存在");
        });

        // ---- static UI (embedded React bundle or --web-dir for development) ----
        svr.Get(R"(/.*)", [this](const Request& req, Response& res) { serve_static(req, res); });
        svr.set_error_handler([](const Request&, Response& res) {
            if (res.status == 404 && res.body.empty()) {
                res.set_content("Not Found", "text/plain; charset=utf-8");
            }
        });
        svr.set_post_routing_handler([this](const Request& req, Response& res) {
            log_request_audit(req, res, "ui");
        });
        setup_mcp();
    }

    // Dedicated loopback listener for /mcp and /mcp/auth/* so agents can use a fixed port
    // independent of the random UI/API port. No /api/* or static routes are exposed here.
    void setup_mcp() {
        mcp_svr.set_payload_max_length(4ULL * 1024 * 1024);
        mcp_svr.new_task_queue = [] { return new httplib::ThreadPool(32); };
        mcp_svr.set_pre_routing_handler([](const Request& req, Response& res) {
            request_start_time() = SteadyClock::now();
            if (!host_header_ok(req.get_header_value("Host"))) {
                send_error(res, 403, "forbidden_host", "仅允许通过本机回环地址访问");
                return httplib::Server::HandlerResponse::Handled;
            }
            return httplib::Server::HandlerResponse::Unhandled;
        });
        mcp_svr.Post("/mcp/auth/request", wrap([this](const Request& req) {
            return mcp.create_auth_request(parse_body(req));
        }));
        mcp_svr.Get("/mcp/auth/status", wrap([this](const Request& req) {
            const std::string request_id = req.has_param("request_id") ? req.get_param_value("request_id") : "";
            const std::string poll_secret = req.has_param("poll_secret") ? req.get_param_value("poll_secret") : "";
            if (request_id.empty() || poll_secret.empty()) {
                throw Error("invalid_input", "缺少 request_id 或 poll_secret", 400);
            }
            return mcp.poll_auth_request(request_id, poll_secret);
        }));
        mcp_svr.Post("/mcp", [this](const Request& req, Response& res) {
            std::string token_value;
            const std::string auth_header = req.get_header_value("Authorization");
            if (auth_header.size() > 7 && lower_copy(auth_header.substr(0, 7)) == "bearer ") {
                token_value = auth_header.substr(7);
                while (!token_value.empty() && token_value.front() == ' ') token_value.erase(token_value.begin());
            }
            if (token_value.empty()) token_value = req.get_header_value("Mcp-Session-Id");
            if (token_value.empty()) token_value = req.get_header_value("X-Keymaker-Mcp-Token");
            json body;
            try {
                body = req.body.empty() ? json::object() : json::parse(req.body);
            } catch (const std::exception&) {
                send_json(res, 400, {{"jsonrpc", "2.0"}, {"id", nullptr}, {"error", {{"code", -32700}, {"message", "Parse error: 请求体不是有效的 JSON"}}}});
                return;
            }
            try {
                McpManager::RpcResponse rpc = mcp.handle_rpc(token_value, body);
                for (const auto& h : rpc.headers) res.set_header(h.first, h.second);
                if (!rpc.has_body) {
                    res.status = rpc.http_status;
                    return;
                }
                send_json(res, rpc.http_status, rpc.body);
            } catch (const Error& e) {
                send_json(res, e.http_status, {{"jsonrpc", "2.0"}, {"id", nullptr}, {"error", {{"code", -32603}, {"message", e.code + ": " + e.what()}}}});
            } catch (const std::exception& e) {
                send_json(res, 500, {{"jsonrpc", "2.0"}, {"id", nullptr}, {"error", {{"code", -32603}, {"message", e.what()}}}});
            }
        });
        mcp_svr.Get("/mcp", [](const Request&, Response& res) {
            res.status = 405;
            res.set_header("Allow", "POST");
            res.set_header("Cache-Control", "no-store");
            res.set_header("X-Content-Type-Options", "nosniff");
            res.set_content("MCP Streamable HTTP endpoint: use POST with JSON-RPC 2.0; server-initiated SSE stream is not supported", "text/plain; charset=utf-8");
        });
        mcp_svr.set_error_handler([](const Request&, Response& res) {
            if (res.status == 404 && res.body.empty()) {
                send_error(res, 404, "not_found", "接口不存在");
            }
        });
        mcp_svr.set_post_routing_handler([this](const Request& req, Response& res) {
            log_request_audit(req, res, "mcp");
        });
    }

    void stop_mcp_listener() {
        mcp_svr.stop();
        if (mcp_thread.joinable()) mcp_thread.join();
    }
};

ApiServer::ApiServer(Service& service, std::string token, std::string web_dir)
    : impl_(std::make_unique<Impl>(service, std::move(token), std::move(web_dir))) {
    impl_->setup();
}

ApiServer::~ApiServer() {
    try {
        impl_->mcp.shutdown();
    } catch (...) {
    }
    try {
        impl_->stop_mcp_listener();
    } catch (...) {
    }
    try {
        impl_->podterm.shutdown();
    } catch (...) {
    }
    try {
        impl_->ssh.shutdown();
        impl_->svr.stop();
    } catch (...) {
    }
}

int ApiServer::bind(const std::string& host, int port, int mcp_port) {
    if (port != 0 && port == mcp_port) {
        throw Error("invalid_input", "MCP 端口不能与界面服务端口相同", 400);
    }
    int actual_mcp = -1;
    if (mcp_port == 0) {
        actual_mcp = impl_->mcp_svr.bind_to_any_port(host);
    } else if (impl_->mcp_svr.bind_to_port(host, mcp_port)) {
        actual_mcp = mcp_port;
    }
    if (actual_mcp < 0) {
        throw Error("io_error", "无法监听 MCP 端口 " + host + ":" + std::to_string(mcp_port) +
                                    "（端口可能已被占用，可用 --mcp-port 或 KEYMAKER_MCP_PORT 指定其他端口）",
                    500);
    }
    int actual = -1;
    if (port == 0) {
        actual = impl_->svr.bind_to_any_port(host);
    } else if (impl_->svr.bind_to_port(host, port)) {
        actual = port;
    }
    if (actual < 0) {
        impl_->mcp_svr.stop();
        throw Error("io_error", "无法监听 " + host + ":" + std::to_string(port), 500);
    }
    impl_->bound_mcp_port.store(actual_mcp);
    impl_->mcp.set_port(actual_mcp);
    return actual;
}

int ApiServer::listen_after_bind() {
    impl_->mcp_thread = std::thread([this] { impl_->mcp_svr.listen_after_bind(); });
    return impl_->svr.listen_after_bind() ? 0 : 1;
}

int ApiServer::mcp_port() const {
    return impl_->bound_mcp_port.load();
}

void ApiServer::stop() {
    try {
        impl_->mcp.shutdown();
    } catch (...) {
    }
    try {
        impl_->stop_mcp_listener();
    } catch (...) {
    }
    try {
        impl_->podterm.shutdown();
    } catch (...) {
    }
    try {
        impl_->ssh.shutdown();
    } catch (...) {
    }
    impl_->svr.stop();
}

} // namespace km
