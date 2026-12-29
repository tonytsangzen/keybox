#include "kube_ops.h"

#include "crypto.h"
#include "error.h"
#include "fsutil.h"
#include "kubeconfig.h"
#include "terminal.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <map>
#include <string>
#include <system_error>
#include <vector>

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace keybox::kubeops {
namespace {

std::string trim_copy(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

std::string lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

int64_t now_s() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

struct ZeroGuard {
    std::string& s;
    ~ZeroGuard() { crypto::secure_zero(s); }
};

struct TempGuard {
    std::string path;
    ~TempGuard() {
        if (!path.empty()) fsutil::remove_regular_file(path);
    }
};

std::string json_str(const json& obj, const char* key, const std::string& def = "") {
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_string()) return def;
    return obj[key].get<std::string>();
}

bool valid_k8s_name(const std::string& s, size_t max_len, bool allow_dot) {
    if (s.empty() || s.size() > max_len) return false;
    if (s.front() == '-' || s.back() == '-') return false;
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '-' || c == '_' || (allow_dot && c == '.')) continue;
        return false;
    }
    return true;
}

std::string display_server(const json& meta, const std::string& content) {
    kubeconfig::Summary summary = kubeconfig::summarize(content);
    if (!summary.current_server.empty()) return summary.current_server;
    return json_str(meta, "server");
}

void reject_local_auth_plugins(const std::string& content) {
    const kubeconfig::Document doc = kubeconfig::parse_document(content);
    if (!doc.valid) throw Error("invalid_kubeconfig", "kubeconfig 内容无法解析", 400);
    if (!doc.data.contains("users") || !doc.data["users"].is_array()) return;
    for (const auto& entry : doc.data["users"]) {
        if (!entry.is_object() || !entry.contains("user") || !entry["user"].is_object()) continue;
        const json& user = entry["user"];
        const bool has_exec = user.contains("exec") && !user["exec"].is_null();
        const bool has_provider = user.contains("auth-provider") && !user["auth-provider"].is_null();
        if (!has_exec && !has_provider) continue;
        const std::string name = entry.value("name", "");
        throw Error("kube_local_auth_forbidden",
                    "kubeconfig 用户「" + name + "」包含本机认证插件（exec / auth-provider）。"
                    "为避免查询或 MCP 操作触发本机代码执行，Keybox 不会运行该配置；请改用静态令牌或客户端证书",
                    409);
    }
}

std::vector<std::string> build_kubectl_prefix(Service& service, sshclient::SshClientManager& ssh,
                                              int64_t config_id, const json& meta, const std::string& content,
                                              const std::string& kubeconfig_path, bool allow_tunnel,
                                              RunOutcome& outcome) {
    reject_local_auth_plugins(content);
    std::vector<std::string> args;
    args.push_back("--kubeconfig");
    args.push_back(kubeconfig_path);
    int64_t jump_host_id = 0;
    if (meta.is_object() && meta.contains("jump_host_id") && meta["jump_host_id"].is_number_integer()) {
        jump_host_id = meta["jump_host_id"].get<int64_t>();
    }
    const std::string server = display_server(meta, content);
    const ServerEndpoint ep = parse_server_url(server);
    if (allow_tunnel && jump_host_id <= 0) {
        if (ep.valid) {
            if (auto global_jump = service.global_jump_host_for_address(ep.host)) {
                jump_host_id = *global_jump;
            }
        }
    }
    outcome.jump_configured = jump_host_id > 0;
    if (!allow_tunnel || jump_host_id <= 0) {
        if (ep.valid) outcome.proxy = service.proxy_endpoint_for_host(ep.host);
        return args;
    }
    if (!ep.valid) {
        throw Error("cluster_server_missing", "当前 kubeconfig 上下文缺少可解析的集群 server 地址，无法通过跳板机访问", 400);
    }
    const json tunnel = ssh.ensure_ephemeral_tunnel(-config_id, jump_host_id, ep.host, ep.port);
    const int local_port = tunnel.value("local_port", 0);
    if (local_port <= 0) {
        throw Error("forward_listen_failed", "无法为集群跳板机建立本地隧道", 502);
    }
    outcome.used_tunnel = true;
    outcome.tunnel_local_port = local_port;
    args.push_back("--server");
    args.push_back(ep.scheme + "://127.0.0.1:" + std::to_string(local_port));
    if (ep.scheme == "https") {
        args.push_back("--tls-server-name");
        args.push_back(ep.host);
    }
    return args;
}

json container_json(const std::string& name, const std::string& image, bool ready, int restarts, const std::string& state,
                    const std::string& state_reason) {
    return json{{"name", name},         {"image", image},     {"ready", ready},   {"restarts", restarts},
                {"state", state},       {"state_reason", state_reason}};
}

json parse_pod_item(const json& item) {
    const json metadata = item.contains("metadata") && item["metadata"].is_object() ? item["metadata"] : json::object();
    const json spec = item.contains("spec") && item["spec"].is_object() ? item["spec"] : json::object();
    const json status = item.contains("status") && item["status"].is_object() ? item["status"] : json::object();

    std::map<std::string, json> status_by_name;
    if (status.contains("containerStatuses") && status["containerStatuses"].is_array()) {
        for (const auto& cs : status["containerStatuses"]) {
            if (cs.is_object() && cs.contains("name") && cs["name"].is_string()) {
                status_by_name[cs["name"].get<std::string>()] = cs;
            }
        }
    }

    json containers = json::array();
    int ready_count = 0;
    int restarts_total = 0;
    std::string fallback_reason;
    auto describe_state = [&](const json& st, std::string& state, std::string& reason) {
        state = "Unknown";
        reason.clear();
        if (!st.is_object() || !st.contains("state") || !st["state"].is_object()) return;
        const json& s = st["state"];
        if (s.contains("running") && s["running"].is_object()) {
            state = "Running";
        } else if (s.contains("waiting") && s["waiting"].is_object()) {
            state = "Waiting";
            reason = json_str(s["waiting"], "reason");
        } else if (s.contains("terminated") && s["terminated"].is_object()) {
            state = "Terminated";
            reason = json_str(s["terminated"], "reason");
        }
    };

    if (spec.contains("containers") && spec["containers"].is_array()) {
        for (const auto& c : spec["containers"]) {
            const std::string name = json_str(c, "name");
            const std::string image = json_str(c, "image");
            bool ready = false;
            int restarts = 0;
            std::string state = "Unknown";
            std::string state_reason;
            auto it = status_by_name.find(name);
            if (it != status_by_name.end()) {
                ready = it->second.value("ready", false);
                restarts = it->second.value("restartCount", 0);
                describe_state(it->second, state, state_reason);
                if (fallback_reason.empty() && !state_reason.empty()) fallback_reason = state_reason;
            }
            if (ready) ++ready_count;
            restarts_total += restarts;
            containers.push_back(container_json(name, image, ready, restarts, state, state_reason));
        }
    }
    // Include any extra statuses that were not present in the pod spec.
    for (const auto& kv : status_by_name) {
        bool seen = false;
        for (const auto& c : containers) {
            if (c.value("name", "") == kv.first) {
                seen = true;
                break;
            }
        }
        if (seen) continue;
        bool ready = kv.second.value("ready", false);
        int restarts = kv.second.value("restartCount", 0);
        std::string state = "Unknown";
        std::string state_reason;
        describe_state(kv.second, state, state_reason);
        if (ready) ++ready_count;
        restarts_total += restarts;
        containers.push_back(container_json(kv.first, "", ready, restarts, state, state_reason));
    }

    const std::string phase = json_str(status, "phase", "Unknown");
    std::string reason = json_str(status, "reason");
    if (reason.empty()) reason = fallback_reason;
    std::string message = json_str(status, "message");
    if (message.size() > 300) message.resize(300);

    json pod;
    pod["namespace"] = json_str(metadata, "namespace", "default");
    pod["name"] = json_str(metadata, "name");
    pod["phase"] = phase;
    pod["reason"] = reason;
    pod["message"] = message;
    pod["ready_count"] = ready_count;
    pod["total_count"] = static_cast<int>(containers.size());
    pod["ready"] = std::to_string(ready_count) + "/" + std::to_string(containers.size());
    pod["restarts"] = restarts_total;
    pod["node_name"] = json_str(spec, "nodeName");
    pod["pod_ip"] = json_str(status, "podIP");
    pod["host_ip"] = json_str(status, "hostIP");
    pod["start_time"] = json_str(status, "startTime");
    if (metadata.contains("deletionTimestamp") && metadata["deletionTimestamp"].is_string()) {
        pod["deletion_timestamp"] = metadata["deletionTimestamp"].get<std::string>();
    } else {
        pod["deletion_timestamp"] = nullptr;
    }
    pod["containers"] = containers;
    return pod;
}

void cleanup_stale_connect_files(const std::string& dir) {
    std::error_code ec;
    auto now = fs::file_time_type::clock::now();
    for (fs::directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), end; !ec && it != end;
         it.increment(ec)) {
        const fs::path& p = it->path();
        const std::string name = p.filename().string();
        if (name.rfind("kube-", 0) != 0) continue;
        std::error_code sec;
        if (!fs::is_regular_file(p, sec) || sec) continue;
        auto ft = fs::last_write_time(p, sec);
        if (sec) continue;
        if (now - ft > std::chrono::hours(24)) fs::remove(p, sec);
    }
}

} // namespace

ServerEndpoint parse_server_url(const std::string& raw) {
    ServerEndpoint out;
    const std::string s = trim_copy(raw);
    const size_t scheme_pos = s.find("://");
    if (scheme_pos == std::string::npos) return out;
    const std::string scheme = lower_copy(s.substr(0, scheme_pos));
    if (scheme != "http" && scheme != "https") return out;
    std::string rest = s.substr(scheme_pos + 3);
    const size_t slash = rest.find_first_of("/?#");
    if (slash != std::string::npos) rest = rest.substr(0, slash);
    if (rest.empty()) return out;
    const size_t at = rest.rfind('@');
    if (at != std::string::npos) rest = rest.substr(at + 1);
    if (rest.empty()) return out;

    std::string host;
    std::string port_str = std::to_string(scheme == "https" ? 443 : 80);
    if (rest.front() == '[') {
        const size_t close = rest.find(']');
        if (close == std::string::npos) return out;
        host = rest.substr(1, close - 1);
        if (close + 1 < rest.size()) {
            if (rest[close + 1] != ':') return out;
            port_str = rest.substr(close + 2);
        }
    } else {
        const size_t colon = rest.rfind(':');
        if (colon != std::string::npos && rest.find(':') == colon) {
            host = rest.substr(0, colon);
            port_str = rest.substr(colon + 1);
        } else {
            host = rest;
        }
    }
    host = trim_copy(host);
    if (host.empty() || port_str.empty() || port_str.size() > 5) return out;
    for (char c : host) {
        if (std::isspace(static_cast<unsigned char>(c)) || c == '/' || c < 0x20 || c == 0x7f) return out;
    }
    for (char c : port_str) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return out;
    }
    int port = 0;
    try {
        port = std::stoi(port_str);
    } catch (...) {
        return out;
    }
    if (port < 1 || port > 65535) return out;
    out.valid = true;
    out.scheme = scheme;
    out.host = host;
    out.port = port;
    return out;
}

std::vector<std::string> build_session_args(Service& service, sshclient::SshClientManager& ssh, int64_t config_id,
                                            const json& meta, const std::string& content, const std::string& kubeconfig_path,
                                            const std::vector<std::string>& tail_args, RunOutcome& outcome) {
    std::vector<std::string> argv =
        build_kubectl_prefix(service, ssh, config_id, meta, content, kubeconfig_path, true, outcome);
    for (const auto& a : tail_args) argv.push_back(a);
    return argv;
}

RunOutcome run_kubectl(Service& service, sshclient::SshClientManager& ssh, int64_t kube_config_id,
                       const std::vector<std::string>& args, int timeout_ms, size_t max_output) {
    RunOutcome outcome;
#ifdef _WIN32
    (void)service;
    (void)ssh;
    (void)kube_config_id;
    (void)args;
    (void)timeout_ms;
    (void)max_output;
    throw Error("not_supported", "当前平台暂不支持执行 kubectl", 501);
#else
    const json meta = service.get_kube_config(kube_config_id);
    std::string content = service.kube_config_content_for_internal_use(kube_config_id);
    ZeroGuard zero{content};

    const std::string temp_dir = (fs::path(service.data_dir()) / "tmp" / "kube").string();
    std::string dir_err;
    if (!fsutil::ensure_private_dir(temp_dir, dir_err)) {
        throw Error("io_error", "无法准备 kubectl 临时目录: " + dir_err, 500);
    }
    const std::string temp_path = fsutil::join_path(temp_dir, "kube-" + crypto::random_hex(8) + ".yaml");
    auto ws = fsutil::write_secure_file(temp_path, content, 0600, false);
    if (ws != fsutil::WriteStatus::Ok) {
        throw Error("io_error", "无法写入临时 kubeconfig 文件", 500);
    }
    TempGuard temp_guard{temp_path};

    std::vector<std::string> argv = build_kubectl_prefix(service, ssh, kube_config_id, meta, content, temp_path, true, outcome);
    for (const auto& a : args) argv.push_back(a);
    outcome.proc = proc::run(proc::kubectl_executable(), argv, timeout_ms, max_output, proxy_child_env(outcome.proxy));
    return outcome;
#endif
}

json list_pods(Service& service, sshclient::SshClientManager& ssh, int64_t kube_config_id, int timeout_ms) {
    const json meta = service.get_kube_config(kube_config_id);
    const RunOutcome outcome =
        run_kubectl(service, ssh, kube_config_id, {"get", "pods", "--all-namespaces", "-o", "json"}, timeout_ms, 8u << 20);
    if (outcome.proc.timed_out) {
        throw Error("kubectl_timeout", "探测集群超时：kubectl 获取 Pods 列表超时", 504);
    }
    if (outcome.proc.exit_code != 0) {
        std::string err = trim_copy(outcome.proc.err);
        if (err.size() > 800) err = err.substr(0, 800) + "…";
        throw Error("kubectl_failed",
                    "kubectl 获取 Pods 列表失败（退出码 " + std::to_string(outcome.proc.exit_code) + "）" +
                        (err.empty() ? "" : "：" + err),
                    502);
    }
    json root;
    try {
        root = json::parse(outcome.proc.out);
    } catch (const std::exception&) {
        throw Error("kubectl_failed", "无法解析 kubectl 返回的 Pods 列表（不是有效 JSON）", 502);
    }
    if (!root.is_object() || !root.contains("items") || !root["items"].is_array()) {
        throw Error("kubectl_failed", "kubectl 返回的数据不是 Pod 列表", 502);
    }
    json pods = json::array();
    for (const auto& item : root["items"]) {
        if (!item.is_object()) continue;
        pods.push_back(parse_pod_item(item));
    }
    std::sort(pods.begin(), pods.end(), [](const json& a, const json& b) {
        const std::string an = a.value("namespace", "") + "/" + a.value("name", "");
        const std::string bn = b.value("namespace", "") + "/" + b.value("name", "");
        return an < bn;
    });
    json out;
    out["cluster"] = meta;
    out["pods"] = pods;
    out["count"] = pods.size();
    out["fetched_at"] = now_s();
    out["duration_ms"] = outcome.proc.duration_ms;
    out["used_jump"] = outcome.used_tunnel;
    out["truncated"] = outcome.proc.truncated;
    return out;
}

std::vector<std::string> build_pod_exec_args(const std::string& ns, const std::string& pod, const std::string& container) {
    std::vector<std::string> args = {"exec", "-it", "-n", ns};
    if (!container.empty()) {
        args.push_back("-c");
        args.push_back(container);
    }
    args.push_back(pod);
    args.push_back("--");
    args.push_back("sh");
    args.push_back("-c");
    args.push_back("if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi");
    return args;
}

json connect_pod(Service& service, sshclient::SshClientManager& ssh, int64_t kube_config_id, const json& params) {
    if (!params.is_object()) throw Error("invalid_input", "请求参数必须为 JSON 对象", 400);
    if (!params.contains("namespace") || !params["namespace"].is_string()) throw Error("invalid_input", "缺少字符串参数 namespace", 400);
    if (!params.contains("pod") || !params["pod"].is_string()) throw Error("invalid_input", "缺少字符串参数 pod", 400);
    const std::string ns = params["namespace"].get<std::string>();
    const std::string pod = params["pod"].get<std::string>();
    if (!valid_k8s_name(ns, 63, false)) throw Error("invalid_input", "namespace 名称无效", 400);
    if (!valid_k8s_name(pod, 253, true)) throw Error("invalid_input", "pod 名称无效", 400);
    std::string container;
    if (params.contains("container") && !params["container"].is_null()) {
        if (!params["container"].is_string()) throw Error("invalid_input", "container 必须为字符串", 400);
        container = params["container"].get<std::string>();
        if (!container.empty() && !valid_k8s_name(container, 63, true)) {
            throw Error("invalid_input", "container 名称无效", 400);
        }
    }
    bool print_only = false;
    if (params.contains("print_only") && !params["print_only"].is_null()) {
        if (!params["print_only"].is_boolean()) throw Error("invalid_input", "print_only 必须为布尔值", 400);
        print_only = params["print_only"].get<bool>();
    }

    const json meta = service.get_kube_config(kube_config_id);
    const std::string cluster_name = json_str(meta, "name");
    const std::vector<std::string> exec_args = build_pod_exec_args(ns, pod, container);

    json out;
    out["cluster_id"] = kube_config_id;
    out["cluster_name"] = cluster_name;
    out["namespace"] = ns;
    out["pod"] = pod;
    out["container"] = container;
    out["warnings"] = json::array();

    if (print_only) {
        std::vector<std::string> kargs = {"--kubeconfig", "<临时 kubeconfig>"};
        for (const auto& a : exec_args) kargs.push_back(a);
        std::string cmd = terminal::shell_quote(proc::kubectl_executable());
        for (const auto& a : kargs) cmd += " " + terminal::shell_quote(a);
        out["ok"] = true;
        out["command"] = cmd;
        out["method"] = "print";
        out["terminal"] = "";
        return out;
    }

    std::string content = service.kube_config_content_for_internal_use(kube_config_id);
    ZeroGuard zero{content};

    const std::string temp_dir = (fs::path(service.data_dir()) / "tmp" / "connect").string();
    std::string dir_err;
    if (!fsutil::ensure_private_dir(temp_dir, dir_err)) {
        throw Error("io_error", "无法准备 Pod 连接临时目录: " + dir_err, 500);
    }
    cleanup_stale_connect_files(temp_dir);
    const std::string temp_path = fsutil::join_path(temp_dir, "kube-" + crypto::random_hex(8) + ".yaml");
    auto ws = fsutil::write_secure_file(temp_path, content, 0600, false);
    if (ws != fsutil::WriteStatus::Ok) {
        throw Error("io_error", "无法写入临时 kubeconfig 文件", 500);
    }

    RunOutcome outcome;
    std::vector<std::string> kargs;
    try {
        kargs = build_kubectl_prefix(service, ssh, kube_config_id, meta, content, temp_path, true, outcome);
    } catch (...) {
        fsutil::remove_regular_file(temp_path);
        throw;
    }
    for (const auto& a : exec_args) kargs.push_back(a);

    std::string kubectl_cmd = terminal::shell_quote(proc::kubectl_executable());
    for (const auto& a : kargs) kubectl_cmd += " " + terminal::shell_quote(a);
    if (outcome.proxy.valid()) {
        std::string env_prefix;
        for (const auto& kv : proxy_child_env(outcome.proxy)) {
            env_prefix += kv.first + "=" + terminal::shell_quote(kv.second) + " ";
        }
        kubectl_cmd = env_prefix + kubectl_cmd;
    }
    const std::string quoted_tmp = terminal::shell_quote(temp_path);
    // The generated launcher runs: cleanup on normal exit (EXIT trap also covers errors).
    const std::string command = "_km_kube_cfg=" + quoted_tmp +
                                "; trap 'rm -f -- \"$_km_kube_cfg\"' EXIT HUP INT TERM; " + kubectl_cmd + "; _km_status=$?; exit $_km_status";

    const std::string launch_dir = (fs::path(service.data_dir()) / "launch").string();
    terminal::LaunchResult launch = terminal::open_ssh_in_terminal(command, launch_dir);
    if (!launch.ok) {
        fsutil::remove_regular_file(temp_path);
        throw Error("terminal_failed", "无法打开系统终端：" + (launch.error.empty() ? "未知错误" : launch.error), 500);
    }
    std::string detail = "在系统终端中连接 Pod " + ns + "/" + pod;
    if (!container.empty()) detail += "（容器：" + container + "）";
    if (outcome.used_tunnel) detail += "，经跳板机隧道";
    try {
        service.record_audit("kube_config.pod_connect", "kube_config", kube_config_id, cluster_name, detail);
    } catch (...) {
    }
    out["ok"] = true;
    out["command"] = command;
    out["method"] = "terminal";
    out["terminal"] = launch.method;
    return out;
}

void stop_config_tunnel(sshclient::SshClientManager& ssh, int64_t kube_config_id) {
    if (kube_config_id <= 0) return;
    ssh.stop_ephemeral_tunnel(-kube_config_id);
}

} // namespace keybox::kubeops
