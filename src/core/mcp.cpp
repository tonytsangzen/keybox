#include "mcp.h"

#include "app_attention.h"
#include "crypto.h"
#include "error.h"
#include "fsutil.h"
#include "kube_ops.h"
#include "proc.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using json = nlohmann::json;
using namespace keybox::proc;

namespace keybox {

namespace {

constexpr int64_t kRequestWaitSeconds = 180;
constexpr int64_t kRequestRetentionSeconds = 600;
constexpr size_t kMaxResolvedRequests = 128;
constexpr int64_t kMinTtlSeconds = 60;
constexpr int64_t kMaxTtlSeconds = 7 * 86400;
constexpr int64_t kMinAutoApproveSeconds = 60;
constexpr int64_t kMaxAutoApproveSeconds = 24 * 3600;
constexpr size_t kMinFingerprintLength = 8;
constexpr size_t kMaxFingerprintLength = 256;
constexpr size_t kMaxToolOutput = 1u << 20;
constexpr size_t kMaxKubectlOutput = 1024 * 1024;

int64_t now_s() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string auto_approval_key_hash(const std::string& key) {
    std::string material = "keybox-mcp-auto-approval-key-v1:" + key;
    std::string digest = crypto::hex_encode(crypto::sha256(material));
    crypto::secure_zero(material);
    return digest;
}

std::string mcp_token_hash(const std::string& token) {
    std::string material = "keybox-mcp-token-v1:" + token;
    std::string digest = crypto::hex_encode(crypto::sha256(material));
    crypto::secure_zero(material);
    return digest;
}

std::string trim_copy(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

bool starts_with(const std::string& s, const char* prefix) {
    return s.rfind(prefix, 0) == 0;
}

bool scp_path_chars_valid(const std::string& path) {
    if (path.empty() || path.size() > 4096) return false;
    for (unsigned char c : path) {
        if (c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

std::string normalize_scp_remote_path(const std::string& raw) {
    std::vector<std::string> parts;
    size_t i = 0;
    while (i < raw.size()) {
        size_t j = raw.find('/', i);
        if (j == std::string::npos) j = raw.size();
        std::string seg = raw.substr(i, j - i);
        if (!seg.empty() && seg != ".") {
            if (seg == "..") {
                if (!parts.empty()) parts.pop_back();
            } else {
                parts.push_back(seg);
            }
        }
        i = j + 1;
    }
    std::string out;
    for (const auto& p : parts) out += "/" + p;
    return out.empty() ? "/" : out;
}

std::string tool_scope(const std::string& tool) {
    if (tool == "get_password") return "password";
    return (tool == "ssh_exec" || tool == "list_hosts" || tool == "port_forward" || tool == "port_forward_delete" ||
            tool == "scp_upload" || tool == "scp_download")
               ? "ssh"
               : "kubernetes";
}

std::string scopes_text(const std::vector<std::string>& scopes) {
    std::string out;
    for (const auto& s : scopes) {
        if (!out.empty()) out += "、";
        out += s == "ssh" ? "SSH 主机操作"
                          : (s == "kubernetes" ? "Kubernetes 命令" : (s == "password" ? "密码箱获取" : s));
    }
    return out;
}

bool commands_require_manual_approval(const json& commands) {
    if (!commands.is_array()) return false;
    for (const auto& c : commands) {
        if (c.is_object() && c.value("tool", "") == "get_password") return true;
        if (c.is_string() && c.get<std::string>() == "get_password") return true;
    }
    return false;
}

std::vector<int64_t> password_entry_ids_from_commands(const json& commands) {
    std::vector<int64_t> out;
    if (!commands.is_array()) return out;
    for (const auto& c : commands) {
        if (!c.is_object() || c.value("tool", "") != "get_password") continue;
        if (!c.contains("id") || !c["id"].is_number_integer()) continue;
        const int64_t id = c["id"].get<int64_t>();
        if (id > 0 && std::find(out.begin(), out.end(), id) == out.end()) out.push_back(id);
    }
    return out;
}

bool has_scope(const std::vector<std::string>& scopes, const std::string& scope) {
    return std::find(scopes.begin(), scopes.end(), scope) != scopes.end();
}

json rpc_error(const json& id, int code, const std::string& message) {
    return {{"jsonrpc", "2.0"}, {"id", id.is_null() ? json(nullptr) : id}, {"error", {{"code", code}, {"message", message}}}};
}

json rpc_result(const json& id, json result) {
    return {{"jsonrpc", "2.0"}, {"id", id}, {"result", std::move(result)}};
}

std::string json_string_arg(const json& obj, const char* key, const std::string& def = "") {
    if (!obj.contains(key) || obj[key].is_null()) return def;
    if (!obj[key].is_string()) throw Error("invalid_input", std::string("参数 ") + key + " 必须为字符串", 400);
    return obj[key].get<std::string>();
}

// ---------------------------------------------------------------------------
// Heuristic risk analysis for MCP authorization requests.
// The result is advisory metadata returned to the UI; it never changes what a
// token is allowed to execute.
// ---------------------------------------------------------------------------

std::string ascii_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool starts_with_s(const std::string& s, const std::string& prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

std::string token_base(const std::string& t) {
    const size_t slash = t.rfind('/');
    return slash == std::string::npos ? t : t.substr(slash + 1);
}

bool is_shell_op(const std::string& t) {
    static const std::set<std::string> ops = {";", "|", "||", "&", "&&", ">", ">>", "<", "<<", ">&", "<&", "(", ")"};
    return ops.count(t) > 0;
}

std::vector<std::string> tokenize_shell(const std::string& raw) {
    std::vector<std::string> out;
    std::string cur;
    bool has = false;
    char quote = 0;
    auto flush = [&]() {
        if (has) {
            out.push_back(ascii_lower(cur));
            cur.clear();
            has = false;
        }
    };
    for (size_t i = 0; i < raw.size(); ++i) {
        const char c = raw[i];
        if (quote) {
            if (c == quote) {
                quote = 0;
            } else {
                cur.push_back(c);
            }
            has = true;
            continue;
        }
        if (c == '\'' || c == '"') {
            quote = c;
            has = true;
            continue;
        }
        if (c == '\\' && i + 1 < raw.size()) {
            cur.push_back(raw[++i]);
            has = true;
            continue;
        }
        if (c == '\n' || c == '\r') {
            flush();
            if (out.empty() || out.back() != ";") out.push_back(";");
            continue;
        }
        if (std::isspace(static_cast<unsigned char>(c))) {
            flush();
            continue;
        }
        if (c == ';' || c == '|' || c == '&' || c == '<' || c == '>' || c == '(' || c == ')') {
            flush();
            std::string op(1, c);
            if (i + 1 < raw.size()) {
                const char n = raw[i + 1];
                if ((c == '|' && n == '|') || (c == '&' && n == '&') || (c == '>' && n == '>') ||
                    (c == '<' && n == '<') || ((c == '>' || c == '<') && n == '&') || (c == '&' && n == '>')) {
                    op.push_back(n);
                    ++i;
                }
            }
            out.push_back(op);
            continue;
        }
        cur.push_back(c);
        has = true;
    }
    flush();
    return out;
}

bool is_critical_delete_path(const std::string& raw) {
    std::string p = trim_copy(ascii_lower(raw));
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    if (p.size() > 2 && p.compare(p.size() - 2, 2, "/*") == 0) p.erase(p.size() - 2);
    static const char* kTemp[] = {"/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", "/dev/shm",
                                  "/var/folders", "/private/var/folders", "$tmpdir"};
    for (const char* root : kTemp) {
        const std::string r(root);
        if (p == r || starts_with_s(p, r + "/")) return false;
    }
    if (p == "/" || p == "*" || p == "~" || p == "$home" || p == "${home}" || p == "." || p == "..") return true;
    static const char* kCritical[] = {"/etc", "/usr", "/var", "/bin", "/sbin", "/lib", "/lib64", "/boot",
                                      "/dev", "/root", "/home", "/sys", "/proc", "/srv"};
    for (const char* root : kCritical) {
        const std::string r(root);
        if (p == r || starts_with_s(p, r + "/")) return true;
    }
    return false;
}

struct RiskReason {
    std::string severity; // high | low
    std::string code;
    std::string title;
    std::string detail;
    int command_index = -1;
};

struct RiskCollector {
    std::vector<RiskReason> items;

    void add(const std::string& severity, const std::string& code, const std::string& title, const std::string& detail,
             int command_index = -1, const std::string& prefix = "") {
        for (const auto& it : items) {
            if (it.code == code && it.command_index == command_index) return;
        }
        RiskReason r;
        r.severity = severity;
        r.code = code;
        r.title = title;
        r.detail = prefix + detail;
        r.command_index = command_index;
        items.push_back(std::move(r));
    }
};

std::string normalize_risk_path(std::string raw) {
    raw = ascii_lower(trim_copy(raw));
    if (raw.empty()) return raw;
    if (raw.find("${tmpdir}") != std::string::npos) {
        const size_t idx = raw.find("${tmpdir}");
        raw.replace(idx, 9, "$tmpdir");
    }
    for (const std::string& prefix : {"${home}", "$home", "~"}) {
        if (raw == prefix) return "$home";
        if (starts_with_s(raw, prefix + "/")) {
            raw = "$home" + raw.substr(prefix.size());
            break;
        }
    }
    while (raw.size() > 1 && raw.back() == '/') raw.pop_back();
    return raw;
}

bool risk_path_has_root(const std::string& p, const std::string& root) {
    if (root.empty()) return false;
    if (p == root) return true;
    return p.size() > root.size() && p.compare(0, root.size(), root) == 0 &&
           (root.back() == '/' || p[root.size()] == '/');
}

bool is_temp_path(const std::string& raw) {
    const std::string p = normalize_risk_path(raw);
    if (p.empty()) return false;
    static const char* roots[] = {"/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", "/dev/shm",
                                  "/var/folders", "/private/var/folders", "$tmpdir"};
    for (const char* root : roots) {
        if (risk_path_has_root(p, root)) return true;
    }
    return false;
}

bool is_dev_sink_path(const std::string& raw) {
    const std::string p = normalize_risk_path(raw);
    if (p.empty()) return false;
    if (!p.empty() && p[0] == '&') return true;
    static const char* roots[] = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd", "/dev/zero"};
    for (const char* root : roots) {
        if (risk_path_has_root(p, root)) return true;
    }
    return false;
}

bool is_startup_path(const std::string& raw) {
    const std::string p = normalize_risk_path(raw);
    if (p.empty()) return false;
    static const char* roots[] = {"/etc/systemd", "/lib/systemd", "/usr/lib/systemd", "/etc/init",
                                  "/etc/rc", "/etc/cron", "/var/spool/cron", "/etc/profile", "/etc/bash",
                                  "/etc/zsh", "/etc/sudoers", "/etc/passwd", "/etc/shadow", "/etc/ld.so",
                                  "/etc/environment", "/etc/update-motd", "/etc/xdg/autostart",
                                  "/etc/init.d", "/etc/network"};
    for (const char* root : roots) {
        if (risk_path_has_root(p, root)) return true;
    }
    static const char* needles[] = {"authorized_keys", ".ssh/", ".bashrc", ".bash_profile", ".zshrc",
                                    ".zprofile", ".profile", ".config/systemd", ".config/autostart", "crontab"};
    for (const char* needle : needles) {
        if (p.find(needle) != std::string::npos) return true;
    }
    return false;
}

bool is_system_path(const std::string& raw) {
    const std::string p = normalize_risk_path(raw);
    if (p.empty() || is_temp_path(p) || is_dev_sink_path(p)) return false;
    static const char* roots[] = {"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/dev",
                                  "/proc", "/sys", "/root", "/opt", "/srv", "/var", "/system", "/library",
                                  "/applications", "/private/etc", "/private/var"};
    for (const char* root : roots) {
        if (risk_path_has_root(p, root)) return true;
    }
    return false;
}

void report_write_path(RiskCollector& risk, int index, const std::string& prefix, const std::string& raw_target) {
    const std::string target = normalize_risk_path(raw_target);
    if (target.empty() || is_dev_sink_path(target)) return;
    if (is_startup_path(target)) {
        risk.add("high", "startup_file_write", "修改启动项或敏感配置文件",
                 "命令会写入「" + raw_target + "」，可能注入启动进程、计划任务或修改系统访问配置", index, prefix);
    } else if (is_system_path(target)) {
        risk.add("high", "system_file_write", "修改系统文件或服务环境",
                 "命令会写入系统路径「" + raw_target + "」，可能破坏目标系统启动、服务环境或文件状态", index, prefix);
    } else if (is_temp_path(target)) {
        risk.add("low", "temp_write", "写入或修改临时文件",
                 "命令会写入临时目录「" + raw_target + "」，不影响目标系统启动、服务环境与持久文件状态", index, prefix);
    } else {
        risk.add("low", "file_write", "写入或修改数据文件",
                 "命令会写入「" + raw_target + "」，属于会修改数据的低风险操作", index, prefix);
    }
}

void report_delete_path(RiskCollector& risk, int index, const std::string& prefix, const std::string& raw_target) {
    const std::string target = normalize_risk_path(raw_target);
    if (target.empty()) return;
    if (is_critical_delete_path(target)) {
        risk.add("high", "critical_delete", "删除关键系统路径",
                 "命令将删除关键路径「" + raw_target + "」，可能造成系统或数据不可恢复的损坏", index, prefix);
    } else if (is_temp_path(target)) {
        risk.add("low", "temp_delete", "删除临时目录文件",
                 "命令仅在临时目录「" + raw_target + "」内删除文件，不影响目标系统启动、服务环境与持久文件状态",
                 index, prefix);
    } else {
        risk.add("high", "data_delete", "删除持久文件或目录",
                 "命令将删除「" + raw_target + "」，可能造成数据完整性破坏或不可恢复的数据丢失", index, prefix);
    }
}

bool is_digits_token(const std::string& t) {
    if (t.empty()) return false;
    for (char c : t) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

bool is_assignment_token(const std::string& t) {
    if (t.empty()) return false;
    if (!(std::isalpha(static_cast<unsigned char>(t[0])) || t[0] == '_')) return false;
    for (size_t i = 1; i < t.size(); ++i) {
        if (t[i] == '=') return true;
        if (!(std::isalnum(static_cast<unsigned char>(t[i])) || t[i] == '_')) return false;
    }
    return false;
}

std::vector<std::vector<std::string>> split_shell_segments(const std::vector<std::string>& tokens, bool& background) {
    std::vector<std::vector<std::string>> segments;
    std::vector<std::string> cur;
    background = false;
    for (const auto& t : tokens) {
        if (t == ";" || t == "&&" || t == "||" || t == "|" || t == "(" || t == ")") {
            if (!cur.empty()) {
                segments.push_back(cur);
                cur.clear();
            }
        } else if (t == "&") {
            background = true;
            if (!cur.empty()) {
                segments.push_back(cur);
                cur.clear();
            }
        } else {
            cur.push_back(t);
        }
    }
    if (!cur.empty()) segments.push_back(cur);
    return segments;
}

std::vector<std::string> extract_command_substitutions(const std::string& raw) {
    std::vector<std::string> out;
    bool in_single = false, in_double = false;
    for (size_t i = 0; i < raw.size(); ++i) {
        const char c = raw[i];
        if (c == '\\' && !in_single) {
            if (i + 1 < raw.size()) ++i;
            continue;
        }
        if (c == '\'' && !in_double) {
            in_single = !in_single;
            continue;
        }
        if (c == '"' && !in_single) {
            in_double = !in_double;
            continue;
        }
        if (in_single) continue;
        if (c == '$' && i + 1 < raw.size() && raw[i + 1] == '(') {
            const size_t start = i + 2;
            int nesting = 1;
            bool sq = false, dq = false;
            size_t j = start;
            for (; j < raw.size(); ++j) {
                const char d = raw[j];
                if (d == '\\' && !sq) {
                    if (j + 1 < raw.size()) ++j;
                    continue;
                }
                if (d == '\'' && !dq) {
                    sq = !sq;
                    continue;
                }
                if (d == '"' && !sq) {
                    dq = !dq;
                    continue;
                }
                if (sq) continue;
                if (d == '(') ++nesting;
                else if (d == ')' && --nesting == 0) break;
            }
            if (j < raw.size()) {
                std::string inner = raw.substr(start, j - start);
                if (!trim_copy(inner).empty()) out.push_back(inner);
                i = j;
            }
            continue;
        }
        if (c == '`') {
            size_t j = i + 1;
            std::string inner;
            while (j < raw.size() && raw[j] != '`') {
                if (raw[j] == '\\' && j + 1 < raw.size()) {
                    inner.push_back(raw[j + 1]);
                    j += 2;
                    continue;
                }
                inner.push_back(raw[j]);
                ++j;
            }
            if (j < raw.size()) {
                if (!trim_copy(inner).empty()) out.push_back(inner);
                i = j;
            }
        }
    }
    return out;
}

bool tokens_have_any(const std::vector<std::string>& tokens, std::initializer_list<const char*> words) {
    for (const auto& t : tokens) {
        for (const char* w : words) {
            if (t == w) return true;
        }
    }
    return false;
}

bool shell_pipes_to_shell(const std::vector<std::string>& tokens, const std::string& prefixed, bool& pipe_shell) {
    static const std::set<std::string> shells = {"sh", "bash", "zsh", "dash", "ksh"};
    pipe_shell = false;
    for (size_t i = 0; i < tokens.size(); ++i) {
        if (tokens[i] != "|") continue;
        for (size_t j = i + 1; j < tokens.size() && !is_shell_op(tokens[j]); ++j) {
            const std::string b = token_base(tokens[j]);
            if (shells.count(b) > 0) {
                pipe_shell = true;
                break;
            }
        }
        if (pipe_shell) break;
    }
    return prefixed.find("<(curl") != std::string::npos || prefixed.find("<(wget") != std::string::npos ||
           (tokens_have_any(tokens, {"curl", "wget"}) && pipe_shell);
}

void analyze_shell_command(const std::string& command, int index, RiskCollector& risk,
                           const std::string& prefix = "", int depth = 0);

// Classifies read-only access (none), non-destructive writes (low) and destructive / service-affecting
// operations (high). It also recurses into nested shells, command substitutions and wrappers.
void classify_shell_side_effects(const std::string& command, int index, RiskCollector& risk,
                                 const std::string& prefix, int depth) {
    if (depth > 4) {
        risk.add("low", "deep_nesting", "命令嵌套层级过深", "嵌套命令无法完整静态分析，按低风险处理", index, prefix);
        return;
    }
    const std::vector<std::string> tokens = tokenize_shell(command);
    if (tokens.empty()) return;
    const std::string lowered = ascii_lower(command);
    bool background = false;
    const std::vector<std::vector<std::string>> segments = split_shell_segments(tokens, background);
    if (background) {
        risk.add("high", "background_task", "启动后台任务",
                 "命令包含后台执行符号（&），可能在当前会话结束后继续运行，形成后台长期任务", index, prefix);
    }

    for (const auto& seg : segments) {
        std::vector<std::string> args;
        for (size_t i = 0; i < seg.size(); ++i) {
            const std::string& t = seg[i];
            if (t == ">" || t == ">>" || t == "&>") {
                if (!args.empty() && is_digits_token(args.back())) args.pop_back();
                if (i + 1 < seg.size()) report_write_path(risk, index, prefix, seg[++i]);
                continue;
            }
            if (t == ">&" || t == "<&" || t == "<<" || t == "<") {
                if (i + 1 < seg.size()) ++i;
                continue;
            }
            args.push_back(t);
        }
        if (args.empty()) continue;

        size_t pos = 0;
        while (pos < args.size()) {
            const std::string& t = args[pos];
            if (is_assignment_token(t) || t == "!" || t == "then" || t == "do" || t == "else" || t == "elif" ||
                t == "if" || t == "while" || t == "until" || t == "for" || t == "in" || t == "fi" || t == "done") {
                ++pos;
                continue;
            }
            break;
        }
        if (pos >= args.size()) continue;

        while (pos < args.size()) {
            const std::string b = token_base(args[pos]);
            if (b == "sudo" || b == "doas") {
                risk.add("high", "sudo", "以 root（sudo）权限执行",
                         "命令通过 " + b + " 以特权身份运行，可能影响整台主机的系统文件、服务与数据", index, prefix);
                ++pos;
                while (pos < args.size()) {
                    if (args[pos] == "-u" || args[pos] == "-g" || args[pos] == "-p") {
                        pos += 2;
                        continue;
                    }
                    if (!args[pos].empty() && args[pos][0] == '-') {
                        ++pos;
                        continue;
                    }
                    break;
                }
                continue;
            }
            if (b == "nohup" || b == "setsid") {
                risk.add("high", "background_task", "启动后台长期任务",
                         "命令使用 " + b + " 脱离当前会话运行，可能形成后台长期任务", index, prefix);
                ++pos;
                continue;
            }
            if (b == "env") {
                ++pos;
                while (pos < args.size() && (is_assignment_token(args[pos]) ||
                                             (!args[pos].empty() && args[pos][0] == '-'))) {
                    ++pos;
                }
                continue;
            }
            if (b == "command" || b == "builtin") {
                ++pos;
                while (pos < args.size() && !args[pos].empty() && args[pos][0] == '-') ++pos;
                continue;
            }
            if (b == "timeout") {
                ++pos;
                while (pos < args.size() && !args[pos].empty() && args[pos][0] == '-') {
                    if ((args[pos] == "-s" || args[pos] == "-k" || args[pos] == "--signal" ||
                         args[pos] == "--kill-after") && pos + 1 < args.size()) {
                        pos += 2;
                        continue;
                    }
                    ++pos;
                }
                if (pos < args.size()) ++pos; // duration
                continue;
            }
            if (b == "nice" || b == "ionice" || b == "stdbuf" || b == "time") {
                ++pos;
                while (pos < args.size() && !args[pos].empty() && args[pos][0] == '-') {
                    if ((args[pos] == "-n" || args[pos] == "-c" || args[pos] == "-i" || args[pos] == "-o" ||
                         args[pos] == "-e") && pos + 1 < args.size()) {
                        pos += 2;
                        continue;
                    }
                    ++pos;
                }
                continue;
            }
            break;
        }
        if (pos >= args.size()) continue;

        const std::string verb = token_base(args[pos]);
        const std::vector<std::string> rest(args.begin() + static_cast<long>(pos) + 1, args.end());
        auto positional = [](const std::vector<std::string>& v) {
            std::vector<std::string> out;
            for (size_t i = 0; i < v.size(); ++i) {
                if (v[i] == "--") {
                    for (size_t j = i + 1; j < v.size(); ++j) out.push_back(v[j]);
                    break;
                }
                if (!v[i].empty() && v[i][0] == '-') continue;
                out.push_back(v[i]);
            }
            return out;
        };

        if (verb == "sh" || verb == "bash" || verb == "zsh" || verb == "dash" || verb == "ksh") {
            bool dash_c = false;
            for (size_t i = 0; i < rest.size(); ++i) {
                if (rest[i] == "-c") {
                    dash_c = true;
                    std::string inner;
                    for (size_t j = i + 1; j < rest.size(); ++j) {
                        if (!inner.empty()) inner += " ";
                        inner += rest[j];
                    }
                    if (inner.empty()) {
                        risk.add("low", "shell_exec", "执行 Shell 命令", "无法解析 Shell -c 内容", index, prefix);
                    } else {
                        analyze_shell_command(inner, index, risk, prefix + "嵌套 Shell 命令：", depth + 1);
                    }
                    break;
                }
                if (rest[i] == "--version" || rest[i] == "-v") return;
            }
            if (dash_c) continue;
            std::string script;
            for (const auto& r : rest) {
                if (r == "-s" || r == "-i" || r == "-l" || r == "--norc") continue;
                if (!r.empty() && r[0] == '-') continue;
                script = r;
                break;
            }
            if (script.empty()) {
                risk.add("high", "interactive_shell", "启动交互式 Shell",
                         "命令会启动 Shell 会话并执行不可预知的操作", index, prefix);
            } else {
                risk.add("high", "script_exec", "执行脚本文件",
                         "命令会运行脚本「" + script + "」，静态审核无法确认脚本内容与影响", index, prefix);
            }
            continue;
        }
        if (verb == "eval") {
            risk.add("high", "eval", "动态执行 Shell 字符串（eval）",
                     "eval 会把拼接的字符串当作命令执行，实际行为可能难以核对", index, prefix);
            std::string inner;
            for (const auto& r : rest) {
                if (!inner.empty()) inner += " ";
                inner += r;
            }
            if (!inner.empty()) analyze_shell_command(inner, index, risk, prefix + "eval 嵌套命令：", depth + 1);
            continue;
        }
        if (verb == "source" || verb == ".") {
            risk.add("high", "script_exec", "加载并执行脚本",
                     "source / . 会执行脚本文件内容，可能修改当前环境或执行任意命令", index, prefix);
            continue;
        }
        if (verb == "python" || verb == "python3" || verb == "node" || verb == "ruby" || verb == "perl" || verb == "php") {
            bool version_only = false;
            bool has_inline = false;
            bool has_file = false;
            for (size_t i = 0; i < rest.size(); ++i) {
                const std::string& r = rest[i];
                if (r == "--version" || r == "-V" || r == "-v") version_only = true;
                if (r == "-c" || r == "-e" || r == "-r") has_inline = true;
            }
            if (version_only && rest.size() == 1) continue;
            if (has_inline) {
                risk.add("high", "dynamic_exec", "动态执行脚本代码",
                         verb + " 以内联代码方式执行脚本，可能包含任意操作", index, prefix);
                continue;
            }
            for (const auto& r : rest) {
                if (!r.empty() && r[0] != '-') {
                    has_file = true;
                    break;
                }
            }
            if (has_file) {
                risk.add("high", "script_exec", "执行脚本文件",
                         "命令会运行脚本文件，静态审核无法确认脚本内容与影响", index, prefix);
            } else {
                risk.add("high", "interactive_shell", "启动交互式解释器",
                         "交互式解释器会话可执行不可预知的操作", index, prefix);
            }
            continue;
        }
        if (verb == "disown" || verb == "screen" || verb == "tmux" || verb == "at" || verb == "systemd-run" ||
            verb == "watch") {
            if ((verb == "screen" || verb == "tmux") &&
                (rest.empty() || rest[0] == "ls" || rest[0] == "-ls")) {
                continue;
            }
            risk.add("high", "background_task", "启动后台或长期任务",
                     "命令使用 " + verb + " 启动后台 / 长时间运行的任务或会话", index, prefix);
            continue;
        }
        if (verb == "su") {
            risk.add("high", "sudo", "以 root（sudo）权限执行",
                     "命令通过 su 切换特权用户执行，可能影响整台主机的系统文件、服务与数据", index, prefix);
            continue;
        }
        if (verb == "rm" || verb == "unlink") {
            bool any_path = false;
            bool any_temp = false;
            bool any_other = false;
            for (const auto& r : rest) {
                if (r == "--") continue;
                if (!r.empty() && r[0] == '-') continue;
                any_path = true;
                if (is_critical_delete_path(r) || !is_temp_path(r)) any_other = true;
                else any_temp = true;
            }
            if (any_other) {
                for (const auto& r : rest) {
                    if (r == "--" || (!r.empty() && r[0] == '-')) continue;
                    report_delete_path(risk, index, prefix, r);
                }
            } else if (any_temp) {
                for (const auto& r : rest) {
                    if (r == "--" || (!r.empty() && r[0] == '-')) continue;
                    report_delete_path(risk, index, prefix, r);
                }
            } else if (!any_path) {
                risk.add("high", "data_delete", "删除文件（目标无法静态确定）",
                         "命令参数中未能识别具体删除路径，可能删除任意持久文件或目录，按高风险处理", index, prefix);
            }
            continue;
        }
        if (verb == "find") {
            bool del = false;
            bool has_exec = false;
            for (const auto& r : rest) {
                if (r == "-delete") del = true;
                if (r == "-exec" || r == "-execdir" || r == "-ok") has_exec = true;
            }
            if (del) {
                std::vector<std::string> roots;
                for (const auto& r : rest) {
                    if (!r.empty() && (r[0] == '-' || r == "!" || r == "(")) break;
                    roots.push_back(r);
                }
                bool critical = false;
                bool all_temp = !roots.empty();
                for (const auto& r : roots) {
                    if (is_critical_delete_path(r)) critical = true;
                    if (!is_temp_path(r)) all_temp = false;
                }
                if (critical) {
                    risk.add("high", "find_delete", "批量删除文件（find -delete）",
                             "find -delete 会批量删除关键路径下的文件，影响范围可能很大", index, prefix);
                } else if (all_temp) {
                    risk.add("low", "temp_delete", "删除临时目录文件",
                             "find -delete 仅在临时目录内批量删除，不影响持久文件状态", index, prefix);
                } else {
                    risk.add("high", "find_delete", "批量删除文件（find -delete）",
                             "find -delete 会批量删除匹配到的所有文件，影响范围可能很大", index, prefix);
                }
                continue;
            }
            if (has_exec) {
                for (size_t i = 0; i < rest.size(); ++i) {
                    if (rest[i] != "-exec" && rest[i] != "-execdir" && rest[i] != "-ok") continue;
                    std::string inner;
                    for (size_t j = i + 1; j < rest.size(); ++j) {
                        if (rest[j] == ";" || rest[j] == "+") break;
                        if (!inner.empty()) inner += " ";
                        inner += rest[j];
                    }
                    if (!inner.empty()) analyze_shell_command(inner, index, risk, prefix + "find -exec：", depth + 1);
                    break;
                }
                continue;
            }
            for (size_t i = 0; i < rest.size(); ++i) {
                if (rest[i] == "-fprint" || rest[i] == "-fprint0" || rest[i] == "-fprintf" || rest[i] == "-fls") {
                    if (i + 1 < rest.size()) report_write_path(risk, index, prefix, rest[i + 1]);
                }
            }
            continue;
        }
        if (verb == "dd") {
            bool has_out = false;
            bool out_sink = false;
            bool out_temp = false;
            for (const auto& r : rest) {
                if (!starts_with_s(r, "of=")) continue;
                has_out = true;
                const std::string target = r.substr(3);
                if (is_dev_sink_path(target)) out_sink = true;
                else if (is_temp_path(target)) out_temp = true;
                else report_write_path(risk, index, prefix, target);
            }
            if (!has_out || out_sink) continue;
            if (out_temp) {
                risk.add("low", "temp_write", "写入临时文件",
                         "dd 写入临时目录，不影响持久文件状态", index, prefix);
            } else {
                risk.add("high", "disk_write", "dd 磁盘 / 设备或文件写入",
                         "dd 可直接覆盖磁盘、分区或重要文件，误用会导致数据永久丢失", index, prefix);
            }
            continue;
        }
        if (verb == "truncate") {
            for (const auto& r : rest) {
                if (!r.empty() && r[0] == '-') continue;
                if (is_temp_path(r) || is_system_path(r) || is_startup_path(r)) {
                    report_write_path(risk, index, prefix, r);
                } else {
                    risk.add("high", "data_truncate", "截断文件内容",
                             "truncate 会将文件截断，可能造成数据丢失", index, prefix);
                }
            }
            continue;
        }
        if (verb == "systemctl") {
            std::string sub;
            for (const auto& r : rest) {
                if (!r.empty() && r[0] == '-') continue;
                sub = r;
                break;
            }
            static const std::set<std::string> ro_subs = {"status",  "is-active", "is-enabled", "is-failed",
                                                          "show",    "cat",       "list-units", "list-unit-files",
                                                          "list-timers", "list-sockets", "list-dependencies", "get-default"};
            if (ro_subs.count(sub) > 0) continue;
            if (sub == "reboot" || sub == "poweroff" || sub == "halt" || sub == "kexec") {
                risk.add("high", "host_power", "重启或关闭主机",
                         "systemctl " + sub + " 会关闭或重启目标主机", index, prefix);
                continue;
            }
            if (!sub.empty()) {
                risk.add("high", "service_change", "停止 / 重启或变更系统服务",
                         "systemctl " + sub + " 会停止、重启、启用或禁用系统服务，可能中断服务或注入常驻进程",
                         index, prefix);
                continue;
            }
        }
        if (verb == "service") {
            std::string sub;
            for (const auto& r : rest) {
                if (!r.empty() && r[0] == '-') continue;
                sub = r;
                break;
            }
            if (sub == "status") continue;
            risk.add("high", "service_change", "停止 / 重启或变更系统服务",
                     "service 命令会停止、重启或启动服务，可能造成服务中断", index, prefix);
            continue;
        }
        if (verb == "killall" || verb == "pkill") {
            risk.add("high", "kill_many", "批量终止进程",
                     verb + " 会按名称终止多个进程，可能中断正在运行的服务", index, prefix);
            continue;
        }
        if (verb == "kill") {
            bool list_only = false;
            bool sigkill = false;
            for (const auto& r : rest) {
                if (r == "-l" || r == "-L") list_only = true;
                if (r == "-9" || r == "-kill" || r == "-sigkill") sigkill = true;
            }
            if (list_only) continue;
            if (sigkill) {
                risk.add("high", "kill_force", "强制终止进程（SIGKILL）",
                         "SIGKILL 会立即杀死进程且不给其清理机会，可能导致数据损坏或服务中断", index, prefix);
            } else {
                risk.add("high", "process_kill", "终止进程",
                         "kill 会终止目标进程，可能造成服务中断", index, prefix);
            }
            continue;
        }
        if (verb == "chmod" || verb == "chown") {
            bool recursive = false;
            for (const auto& r : rest) {
                if (r == "--recursive" || (r.size() > 1 && r[0] == '-' && r[1] != '-' && r.find('R') != std::string::npos)) {
                    recursive = true;
                }
            }
            if (verb == "chmod") {
                bool world = false;
                for (const auto& r : rest) {
                    if (!r.empty() && r[0] == '-') continue;
                    world = r.find("777") != std::string::npos || r == "a+rwx" || r == "ugo+rwx" || r == "a=rwx";
                    break;
                }
                if (recursive && world) {
                    risk.add("high", "chmod_777_recursive", "递归开放 777 权限",
                             "chmod -R 777 会把目标目录下所有文件与目录设为所有人可读写执行，存在严重安全风险",
                             index, prefix);
                    continue;
                }
                if (recursive) {
                    risk.add("high", "chmod_recursive", "递归修改文件权限",
                             "chmod -R 会递归修改大量文件的权限，可能破坏服务或安全策略", index, prefix);
                    continue;
                }
                if (world) {
                    risk.add("high", "chmod_world", "开放所有用户读写执行权限",
                             "chmod 777 对所有用户开放该路径的读写执行权限", index, prefix);
                    continue;
                }
            } else if (recursive) {
                risk.add("high", "chown_recursive", "递归修改文件属主",
                         "chown -R 会递归修改大量文件的所属用户 / 组，可能破坏服务权限", index, prefix);
                continue;
            }
            risk.add("low", verb == "chmod" ? "file_permission" : "file_owner", "修改文件权限或属主",
                     "命令会修改文件元数据，属于低风险文件写入操作", index, prefix);
            continue;
        }
        if (verb == "iptables" || verb == "ip6tables" || verb == "nft" || verb == "ufw") {
            bool read_only = true;
            if (verb == "ufw") {
                for (const auto& r : rest) {
                    if (r == "status") read_only = true;
                    else if (r == "disable" || r == "reset" || r == "enable" || r == "allow" ||
                             r == "deny" || r == "delete" || r == "insert") read_only = false;
                }
            } else {
                bool mutate = false;
                for (const auto& r : rest) {
                    if (r == "-A" || r == "-I" || r == "-D" || r == "-F" || r == "--flush" || r == "-P" ||
                        r == "flush" || r == "add" || r == "delete" || r == "insert") {
                        mutate = true;
                    }
                }
                read_only = !mutate;
            }
            if (read_only) continue;
            risk.add("high", "firewall_change", "修改防火墙规则",
                     "命令会变更主机防火墙 / 路由规则，可能导致服务不可达或暴露端口", index, prefix);
            continue;
        }
        if (verb == "crontab") {
            bool list_only = false;
            bool remove = false;
            for (const auto& r : rest) {
                if (r == "-l") list_only = true;
                if (r == "-r") remove = true;
            }
            if (list_only) continue;
            if (remove) {
                risk.add("high", "cron_remove", "删除计划任务（crontab -r）",
                         "crontab -r 会删除当前用户的全部定时任务", index, prefix);
            } else {
                risk.add("high", "startup_file_write", "修改计划任务（crontab）",
                         "crontab 会安装或修改定时任务，可能注入启动进程或后台长期任务", index, prefix);
            }
            continue;
        }
        if (verb == "apt" || verb == "apt-get" || verb == "yum" || verb == "dnf" || verb == "zypper" ||
            verb == "apk" || verb == "pip" || verb == "pip3" || verb == "npm" || verb == "yarn" ||
            verb == "pnpm" || verb == "gem" || verb == "brew") {
            static const std::set<std::string> ro_subs = {"list", "search", "show", "info", "view", "depends",
                                                          "rdepends", "policy"};
            std::string sub;
            for (const auto& r : rest) {
                if (!r.empty() && r[0] == '-') continue;
                sub = r;
                break;
            }
            if (sub.empty() || ro_subs.count(sub) > 0) continue;
            const bool remove = sub == "remove" || sub == "purge" || sub == "autoremove" ||
                                sub == "erase" || sub == "del" || sub == "uninstall";
            if (remove) {
                risk.add("high", "package_remove", "卸载系统 / 全局软件包",
                         "命令会卸载软件包，可能导致依赖该软件的服务不可用", index, prefix);
            } else {
                risk.add("high", "package_change", "安装或升级软件包",
                         "命令会安装、升级或变更软件包，可能改变服务环境或启动常驻进程", index, prefix);
            }
            continue;
        }
        if (verb == "curl" || verb == "wget") {
            bool upload = false;
            bool output = false;
            bool has_output_target = false;
            for (size_t i = 0; i < rest.size(); ++i) {
                const std::string& r = rest[i];
                if (starts_with_s(r, "--data") || starts_with_s(r, "--form") ||
                    starts_with_s(r, "--upload-file") || starts_with_s(r, "--post-data") ||
                    starts_with_s(r, "--post-file") || r == "-d" || r == "-F" || r == "-T") {
                    upload = true;
                }
                if (r == "-o" || r == "--output" || r == "-O" || r == "--output-document") {
                    output = true;
                    if (i + 1 < rest.size()) {
                        has_output_target = true;
                        report_write_path(risk, index, prefix, rest[i + 1]);
                    }
                }
            }
            if (upload) {
                risk.add("high", "network_upload", "通过网络上传 / 远程复制数据",
                         "命令包含网络上传操作，可能外传主机数据", index, prefix);
                continue;
            }
            if (output && !has_output_target) {
                risk.add("low", "file_write", "下载并写入文件",
                         "命令会将下载内容写入当前目录", index, prefix);
            }
            continue;
        }
        if (verb == "scp" || verb == "rsync") {
            risk.add("high", "network_upload", "通过网络上传 / 远程复制数据",
                     "命令包含网络复制操作，可能外传主机数据或改变远端文件", index, prefix);
            continue;
        }
        if (verb == "tee") {
            bool any = false;
            for (const auto& r : rest) {
                if (!r.empty() && r[0] == '-') continue;
                any = true;
                report_write_path(risk, index, prefix, r);
            }
            if (!any) risk.add("low", "file_write", "写入标准输出文件", "tee 会将内容写入文件", index, prefix);
            continue;
        }
        if (verb == "cp" || verb == "mv" || verb == "install" || verb == "ln") {
            const std::vector<std::string> pos_args = positional(rest);
            if (pos_args.empty()) {
                risk.add("low", "file_write", "写入或移动文件", "命令会修改文件系统内容", index, prefix);
                continue;
            }
            const std::string dest = pos_args.back();
            if (is_critical_delete_path(dest)) report_delete_path(risk, index, prefix, dest);
            else report_write_path(risk, index, prefix, dest);
            if (verb == "mv" || verb == "install") {
                for (size_t i = 0; i + 1 < pos_args.size(); ++i) {
                    if (is_startup_path(pos_args[i]) || is_system_path(pos_args[i])) {
                        report_write_path(risk, index, prefix, pos_args[i]);
                    }
                }
            }
            continue;
        }
        if (verb == "touch" || verb == "mkdir" || verb == "rmdir") {
            bool any = false;
            for (const auto& r : rest) {
                if (!r.empty() && r[0] == '-') continue;
                any = true;
                report_write_path(risk, index, prefix, r);
            }
            if (!any) risk.add("low", "file_write", "修改文件或目录", "命令会修改文件系统内容", index, prefix);
            continue;
        }
        if (verb == "sed") {
            bool inplace = false;
            for (const auto& r : rest) {
                if (r == "-i" || starts_with_s(r, "-i") || r == "--in-place" || starts_with_s(r, "--in-place=")) {
                    inplace = true;
                }
            }
            if (!inplace) continue;
            const std::vector<std::string> pos_args = positional(rest);
            bool any = false;
            if (pos_args.size() >= 2) {
                for (size_t i = 1; i < pos_args.size(); ++i) {
                    any = true;
                    report_write_path(risk, index, prefix, pos_args[i]);
                }
            } else if (pos_args.size() == 1) {
                any = true;
                report_write_path(risk, index, prefix, pos_args[0]);
            }
            if (!any) risk.add("low", "file_edit", "原地修改文件", "sed -i 会原地修改文件内容", index, prefix);
            continue;
        }
        if (verb == "awk" || verb == "gawk" || verb == "mawk") {
            if (lowered.find("system(") != std::string::npos || lowered.find("| sh") != std::string::npos ||
                lowered.find("| bash") != std::string::npos) {
                risk.add("high", "dynamic_exec", "awk 中执行系统命令",
                         "awk 脚本包含 system() 或管道到 Shell，可执行任意命令", index, prefix);
            }
            continue;
        }
        if (verb == "git") {
            std::string sub;
            for (const auto& r : rest) {
                if (!r.empty() && r[0] == '-') continue;
                sub = r;
                break;
            }
            static const std::set<std::string> ro_subs = {"status", "log", "diff", "show", "rev-parse",
                                                          "describe", "blame", "grep", "ls-files", "ls-tree",
                                                          "cat-file", "shortlog", "whatchanged"};
            if (ro_subs.count(sub) > 0) continue;
            if ((sub == "branch" && !tokens_have_any(rest, {"-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy"})) ||
                (sub == "tag" && !tokens_have_any(rest, {"-d", "-a", "-s", "-f"})) ||
                (sub == "remote" && !tokens_have_any(rest, {"add", "remove", "rename", "set-url"})) ||
                (sub == "config" && !tokens_have_any(rest, {"--unset", "--add", "--replace-all", "--global", "--system"}))) {
                continue;
            }
            if (sub == "push") {
                risk.add("high", "network_upload", "推送代码到远端仓库",
                         "git push 会通过网络发送仓库内容，可能外传数据", index, prefix);
                continue;
            }
            if ((sub == "reset" && tokens_have_any(rest, {"--hard", "--mixed", "--soft"})) ||
                sub == "clean" || sub == "restore") {
                risk.add("high", "data_delete", "Git 丢弃或覆盖本地更改",
                         "git " + sub + " 可能不可恢复地删除本地修改或未跟踪文件", index, prefix);
                continue;
            }
            risk.add("low", "file_write", "修改 Git 仓库或文件",
                     "git " + sub + " 会修改工作区、索引或仓库数据", index, prefix);
            continue;
        }
        if (verb == "docker" || verb == "podman") {
            std::string sub;
            for (const auto& r : rest) {
                if (!r.empty() && r[0] == '-') continue;
                sub = r;
                break;
            }
            static const std::set<std::string> ro_subs = {"ps", "images", "logs", "inspect", "version", "info",
                                                          "stats", "top", "history", "port", "diff", "events"};
            if (ro_subs.count(sub) > 0) continue;
            if (sub == "exec") {
                risk.add("low", "container_exec", "在容器内执行命令",
                         "容器 exec 会在容器内执行命令，可能修改容器状态", index, prefix);
                size_t idx = 0;
                while (idx < rest.size() && (rest[idx].empty() || rest[idx][0] == '-')) {
                    if ((rest[idx] == "-e" || rest[idx] == "-u" || rest[idx] == "-w") && idx + 1 < rest.size()) ++idx;
                    ++idx;
                }
                if (idx + 1 < rest.size()) {
                    std::string inner;
                    for (size_t j = idx + 1; j < rest.size(); ++j) {
                        if (!inner.empty()) inner += " ";
                        inner += rest[j];
                    }
                    analyze_shell_command(inner, index, risk, prefix + "容器内命令：", depth + 1);
                }
                continue;
            }
            risk.add("high", "service_change", "变更容器 / 服务状态",
                     "docker " + sub + " 会创建、停止、删除或变更容器与镜像，可能中断服务或产生后台任务",
                     index, prefix);
            continue;
        }
        if (verb == "mount" || verb == "umount" || verb == "swapon" || verb == "swapoff" ||
            verb == "modprobe" || verb == "insmod" || verb == "rmmod" || verb == "sysctl") {
            if (verb == "mount" && rest.empty()) continue;
            if (verb == "sysctl" && !tokens_have_any(rest, {"-w", "--write", "-p", "--load"}) &&
                lowered.find('=') == std::string::npos) {
                continue;
            }
            risk.add("high", "system_change", "修改系统挂载 / 内核参数",
                     "命令会变更挂载点、内核模块或内核参数，可能导致系统环境变化或服务中断", index, prefix);
            continue;
        }
        if (verb == "date") {
            if (tokens_have_any(rest, {"-s", "--set"})) {
                risk.add("high", "system_change", "修改系统时间", "date -s 会修改系统时钟，可能影响服务与启动流程", index, prefix);
                continue;
            }
        }
        if (verb == "hostname") {
            if (!rest.empty() && !tokens_have_any(rest, {"-f", "-s", "-i", "-I", "-d", "--fqdn", "--short", "--ip-address"})) {
                risk.add("high", "system_change", "修改主机名", "修改主机名可能影响服务环境", index, prefix);
                continue;
            }
        }
        if (verb == "ip") {
            const bool mutate = tokens_have_any(rest, {"set", "add", "del", "delete", "change", "replace",
                                                       "flush", "append", "prepend", "up", "down"});
            if (mutate) {
                risk.add("high", "system_change", "修改网络配置",
                         "ip 命令会变更网络接口、地址或路由，可能导致服务中断或网络不可达", index, prefix);
                continue;
            }
        }
        if (verb == "xargs") {
            std::string inner;
            for (size_t i = 0; i < rest.size(); ++i) {
                if (!rest[i].empty() && rest[i][0] == '-') {
                    if ((rest[i] == "-n" || rest[i] == "-P" || rest[i] == "-I" || rest[i] == "-L" ||
                         rest[i] == "-s" || rest[i] == "-d") && i + 1 < rest.size()) {
                        ++i;
                    }
                    continue;
                }
                if (!inner.empty()) inner += " ";
                inner += rest[i];
            }
            if (!inner.empty()) analyze_shell_command(inner, index, risk, prefix + "xargs：", depth + 1);
            continue;
        }
        if (verb == "sort") {
            for (size_t i = 0; i < rest.size(); ++i) {
                if ((rest[i] == "-o" || rest[i] == "--output") && i + 1 < rest.size()) {
                    report_write_path(risk, index, prefix, rest[i + 1]);
                }
            }
            continue;
        }
        if (verb == "uniq") {
            const std::vector<std::string> pos_args = positional(rest);
            if (pos_args.size() >= 2) report_write_path(risk, index, prefix, pos_args[1]);
            continue;
        }
        if (verb == "nc" || verb == "ncat" || verb == "netcat") {
            bool rev = false;
            bool listen = false;
            bool scan = false;
            for (const auto& r : rest) {
                if (r == "-e" || r == "-c") rev = true;
                if (r == "-l") listen = true;
                if (r == "-z") scan = true;
            }
            if (rev) {
                risk.add("high", "reverse_shell", "疑似反弹 Shell / 反向连接",
                         "命令包含 nc -e 等反向 Shell 特征，可能被用于绕过访问控制建立远程控制通道",
                         index, prefix);
                continue;
            }
            if (scan) continue;
            if (listen) {
                risk.add("high", "background_task", "监听网络端口",
                         "nc 监听端口会启动后台网络服务", index, prefix);
                continue;
            }
            risk.add("low", "network_client", "建立网络连接", "nc 会建立网络连接或传输数据", index, prefix);
            continue;
        }
        if (verb == "ssh") {
            risk.add("high", "remote_exec", "通过 SSH 远程执行",
                     "命令会发起 SSH 远程连接或执行远端命令，实际行为难以静态审核", index, prefix);
            continue;
        }
        static const std::set<std::string> read_only = {
            "echo",     "printf",    "true",     "false",     ":",         "test",      "[",           "[[",
            "pwd",      "cd",        "export",   "unset",     "set",       "alias",     "unalias",     "umask",
            "ulimit",   "shift",     "return",   "exit",      "basename",  "dirname",   "readlink",    "realpath",
            "stat",     "file",      "which",    "whereis",   "type",      "whoami",    "id",          "groups",
            "printenv", "uname",     "uptime",   "free",      "df",        "du",        "ps",          "pgrep",
            "pidof",    "top",       "htop",     "ls",        "ll",        "la",        "tree",        "cat",
            "head",     "tail",      "less",     "more",      "grep",      "egrep",     "fgrep",       "rg",
            "wc",       "cut",       "tr",       "column",    "jq",        "yq",        "sleep",       "journalctl",
            "dmesg",    "lsblk",     "blkid",     "lsof",      "ss",        "netstat",   "ifconfig",    "ping",
            "traceroute", "dig",     "nslookup",  "host",      "nvidia-smi", "iostat",   "vmstat",      "mpstat",
            "sar",      "cal",       "seq",       "yes",       "date",      "hostname",  "ip",          "who",
            "w",        "last",      "lastlog",   "sha256sum", "sha1sum",   "md5sum",    "sha512sum",   "b2sum",
            "xxd",      "od",        "hexdump",   "strings",   "diff",      "cmp",       "comm",        "paste",
            "fold",     "nl",        "tac",       "rev",       "base64",    "getent",    "arch",        "nproc",
            "lscpu",    "lsmem",     "lsusb",     "lspci",     "lsmod",
        };
        if (read_only.count(verb) > 0) continue;
        if (verb == "env" || verb == "find" || verb == "sed" || verb == "awk" || verb == "git" ||
            verb == "curl" || verb == "wget" || verb == "systemctl" || verb == "service") {
            continue;
        }
        risk.add("low", "write_or_side_effect", "执行可能写入数据或产生副作用的命令",
                 "命令「" + verb + "」不在只读命令列表中，可能写入数据或改变运行状态", index, prefix);
    }
}

void analyze_shell_command(const std::string& command, int index, RiskCollector& risk,
                           const std::string& prefix, int depth) {
    const std::vector<std::string> tokens = tokenize_shell(command);
    const std::string lowered = ascii_lower(command);
    if (tokens.empty()) return;
    auto add = [&](const std::string& severity, const std::string& code, const std::string& title, const std::string& detail) {
        risk.add(severity, code, title, detail, index, prefix);
    };
    if (depth < 4) {
        for (const auto& sub : extract_command_substitutions(command)) {
            analyze_shell_command(sub, index, risk, prefix + "命令替换：", depth + 1);
        }
    }
    classify_shell_side_effects(command, index, risk, prefix, depth);

    bool has_fetch = false;
    for (size_t i = 0; i < tokens.size(); ++i) {
        const std::string tok = tokens[i];
        if (is_shell_op(tok)) continue;
        const std::string b = token_base(tok);
        if (b == "curl" || b == "wget") has_fetch = true;

        if (b == "rm") {
            bool end_opts = false;
            std::vector<std::string> paths;
            for (size_t j = i + 1; j < tokens.size(); ++j) {
                const std::string& t = tokens[j];
                if (is_shell_op(t)) break;
                if (!end_opts && t == "--") {
                    end_opts = true;
                    continue;
                }
                if (!end_opts && t.size() > 1 && t[0] == '-') continue;
                paths.push_back(t);
            }
            for (const auto& p : paths) {
                if (is_critical_delete_path(p)) {
                    add("high", "critical_delete", "删除关键系统路径",
                        "rm 将删除关键路径「" + p + "」，可能造成系统或数据不可恢复的损坏");
                    break;
                }
            }
        }

        if (starts_with_s(b, "mkfs")) {
            add("high", "format_disk", "格式化文件系统", "mkfs 会格式化目标分区 / 设备，清除其中所有数据");
        }
        if (b == "fdisk" || b == "sfdisk" || b == "sgdisk" || b == "parted" || b == "wipefs" || b == "blkdiscard") {
            add("high", "partition_edit", "修改磁盘分区表", "命令会修改分区表或擦除设备签名，可能导致数据丢失或系统无法启动");
        }
        if (b == "shred") {
            add("high", "shred", "不可恢复擦除文件（shred）", "shred 会反复覆写文件内容，删除后无法恢复");
        }
        if (b == "shutdown" || b == "reboot" || b == "halt" || b == "poweroff") {
            add("high", "host_power", "重启或关闭主机", "命令会立即关闭或重启目标主机，中断其上的所有服务");
        }
        if (b == "init") {
            for (size_t j = i + 1; j < tokens.size() && !is_shell_op(tokens[j]); ++j) {
                if (tokens[j] == "0" || tokens[j] == "6") {
                    add("high", "host_power", "重启或关闭主机", "init " + tokens[j] + " 会切换运行级别并关闭或重启主机");
                    break;
                }
            }
        }
        if (b == "systemctl") {
            std::string sub;
            for (size_t j = i + 1; j < tokens.size() && !is_shell_op(tokens[j]); ++j) {
                if (!tokens[j].empty() && tokens[j][0] == '-') continue;
                sub = tokens[j];
                break;
            }
            if (sub == "reboot" || sub == "poweroff" || sub == "halt" || sub == "kexec") {
                add("high", "host_power", "重启或关闭主机", "systemctl " + sub + " 会关闭或重启目标主机");
            } else if (sub == "stop" || sub == "restart" || sub == "disable" || sub == "mask" || sub == "isolate" ||
                       sub == "start" || sub == "enable" || sub == "reload" || sub == "try-restart" ||
                       sub == "daemon-reload" || sub == "daemon-reexec" || sub == "preset" || sub == "reset-failed" ||
                       sub == "edit" || sub == "link" || sub == "unmask") {
                add("high", "service_change", "停止 / 重启或变更系统服务", "systemctl " + sub + " 会中断、启动或禁用系统服务，可能影响业务可用性或注入常驻进程");
            }
        }
        if (b == "killall" || b == "pkill") {
            add("high", "kill_many", "批量终止进程", b + " 会按名称终止多个进程，可能中断正在运行的服务");
        }
        if (b == "kill") {
            bool sigkill = false;
            bool pid1 = false;
            for (size_t j = i + 1; j < tokens.size() && !is_shell_op(tokens[j]); ++j) {
                if (tokens[j] == "-9" || tokens[j] == "-kill" || tokens[j] == "-sigkill") sigkill = true;
                if (tokens[j] == "1") pid1 = true;
            }
            if (sigkill && pid1) {
                add("high", "kill_pid1", "强制终止 1 号进程", "向 PID 1 发送 SIGKILL 通常会导致主机或容器立即崩溃");
            } else if (sigkill) {
                add("high", "kill_force", "强制终止进程（SIGKILL）", "SIGKILL 会立即杀死进程且不给其清理机会，可能导致数据损坏或服务中断");
            }
        }
        if (b == "chmod") {
            bool recursive = false, world = false;
            std::string mode;
            for (size_t j = i + 1; j < tokens.size() && !is_shell_op(tokens[j]); ++j) {
                const std::string& t = tokens[j];
                if (t.size() > 1 && t[0] == '-') {
                    if (t == "--recursive" || (t[1] != '-' && t.find('r') != std::string::npos)) recursive = true;
                    continue;
                }
                if (mode.empty()) mode = t;
            }
            world = mode.find("777") != std::string::npos || mode == "a+rwx" || mode == "ugo+rwx" || mode == "a=rwx";
            if (recursive && world) {
                add("high", "chmod_777_recursive", "递归开放 777 权限", "chmod -R 777 会把目标目录下所有文件与目录设为所有人可读写执行，存在严重安全风险");
            } else if (recursive) {
                add("high", "chmod_recursive", "递归修改文件权限", "chmod -R 会递归修改大量文件的权限，可能破坏服务或安全策略");
            } else if (world) {
                add("high", "chmod_world", "开放所有用户读写执行权限", "chmod " + mode + " 对所有用户开放该路径的读写执行权限");
            }
        }
        if (b == "chown") {
            bool recursive = false;
            for (size_t j = i + 1; j < tokens.size() && !is_shell_op(tokens[j]); ++j) {
                const std::string& t = tokens[j];
                if (t == "--recursive" || (t.size() > 1 && t[0] == '-' && t[1] != '-' && t.find('r') != std::string::npos)) {
                    recursive = true;
                    break;
                }
            }
            if (recursive) add("high", "chown_recursive", "递归修改文件属主", "chown -R 会递归修改大量文件的所属用户 / 组，可能破坏服务权限");
        }
        if (b == "iptables" || b == "ip6tables" || b == "nft" || b == "ufw") {
            if (b == "ufw") {
                for (size_t j = i + 1; j < tokens.size() && !is_shell_op(tokens[j]); ++j) {
                    if (tokens[j] == "disable" || tokens[j] == "reset") {
                        add("high", "firewall_change", "修改防火墙规则", "ufw " + tokens[j] + " 会关闭或重置主机防火墙规则");
                        break;
                    }
                }
            } else if (tokens_have_any(std::vector<std::string>(tokens.begin() + static_cast<long>(i), tokens.end()),
                                       {"-f", "--flush", "-a", "-i", "-d", "-p", "flush", "delete", "add", "insert"})) {
                add("high", "firewall_change", "修改防火墙规则", "命令会变更主机防火墙 / 路由规则，可能导致服务不可达或暴露端口");
            }
        }
        if (b == "crontab") {
            for (size_t j = i + 1; j < tokens.size() && !is_shell_op(tokens[j]); ++j) {
                if (tokens[j] == "-r") {
                    add("high", "cron_remove", "删除计划任务（crontab -r）", "crontab -r 会删除当前用户的全部定时任务");
                    break;
                }
            }
        }
    }

    // Sensitive files: modification / reads.
    struct SensitiveFile {
        const char* needle;
        const char* label;
    };
    static const SensitiveFile kSensitive[] = {
        {"/etc/sudoers", "/etc/sudoers（sudo 权限配置）"},
        {"/etc/shadow", "/etc/shadow（账户口令哈希）"},
        {"/etc/passwd", "/etc/passwd（系统账户信息）"},
        {"authorized_keys", "authorized_keys（SSH 授权公钥）"},
    };
    for (const auto& sf : kSensitive) {
        if (lowered.find(sf.needle) == std::string::npos) continue;
        bool mutating = tokens_have_any(tokens, {"tee", "rm", "mv", "cp", "dd", "chmod", "chown", "truncate", "visudo", "install", ">"});
        for (const auto& t : tokens) {
            if (t == ">" || t == ">>") mutating = true;
            if (token_base(t) == "sed" && tokens_have_any(tokens, {"-i"})) mutating = true;
        }
        if (mutating) {
            add("high", "sensitive_file_write", "修改敏感系统 / SSH 文件", "命令可能修改 " + std::string(sf.label) + "，可导致提权、持久化访问或系统配置被篡改");
        } else {
            add("high", "sensitive_file_read", "访问敏感系统 / SSH 文件", "命令涉及 " + std::string(sf.label) + "，可能泄露敏感凭据或系统配置");
        }
        break;
    }
    static const SensitiveFile kPrivateKeys[] = {
        {"id_rsa", "id_rsa"}, {"id_ed25519", "id_ed25519"}, {"id_ecdsa", "id_ecdsa"}, {"id_dsa", "id_dsa"},
    };
    for (const auto& pk : kPrivateKeys) {
        const std::string needle(pk.needle);
        const size_t pos = lowered.find(needle);
        if (pos == std::string::npos) continue;
        if (lowered.find(needle + ".pub") != std::string::npos && lowered.find(needle + ".pub") == pos) continue;
        add("high", "private_key_access", "访问 SSH 私钥文件", "命令涉及 SSH 私钥「" + std::string(pk.label) + "」，可能读取或外传私钥");
        break;
    }

    // Shell injection / remote code execution / reverse shell.
    bool pipe_shell = false;
    const bool remote_exec = shell_pipes_to_shell(tokens, lowered, pipe_shell);
    if (remote_exec) {
        add("high", "remote_exec", "下载并执行远程脚本", "通过 curl / wget 获取内容并直接交给 Shell 执行，可能运行任意代码");
    } else if (pipe_shell) {
        add("high", "pipe_shell", "将其他命令输出管道到 Shell 执行", "命令把其他命令的输出直接交给 Shell 执行，实际执行内容可能难以预判");
    }
    if (tokens_have_any(tokens, {"eval"})) {
        add("high", "eval", "动态执行 Shell 字符串（eval）", "eval 会把拼接的字符串当作命令执行，实际行为可能难以核对");
    }
    bool rev_shell = lowered.find("/dev/tcp/") != std::string::npos;
    for (size_t i = 0; i < tokens.size(); ++i) {
        const std::string b = token_base(tokens[i]);
        if ((b == "nc" || b == "ncat" || b == "netcat") && tokens_have_any(tokens, {"-e", "-c"})) rev_shell = true;
    }
    if (rev_shell) {
        add("high", "reverse_shell", "疑似反弹 Shell / 反向连接", "命令包含 /dev/tcp 或 nc -e 等反向 Shell 特征，可能被用于绕过访问控制建立远程控制通道");
    }
    if (lowered.find(":(){") != std::string::npos || lowered.find(": () {") != std::string::npos) {
        add("high", "fork_bomb", "疑似 Fork 炸弹", "命令包含递归自我复制的函数，可能迅速耗尽主机进程资源");
    }

    // Network upload / remote copy.
    bool network_upload = false;
    if (has_fetch) {
        for (const auto& t : tokens) {
            if (starts_with_s(t, "--data") || starts_with_s(t, "--form") || starts_with_s(t, "--upload-file") ||
                starts_with_s(t, "--post-data") || starts_with_s(t, "--post-file") || t == "-d") {
                network_upload = true;
            }
        }
    }
    for (const auto& t : tokens) {
        const std::string b = token_base(t);
        if (b == "scp" || b == "rsync") network_upload = true;
    }
    if (network_upload && !remote_exec) {
        add("high", "network_upload", "通过网络上传 / 远程复制数据", "命令包含网络上传或远程复制操作（curl 上传参数、scp、rsync 等），可能外传主机数据");
    }

    // Package removal.
    for (size_t i = 0; i < tokens.size(); ++i) {
        const std::string b = token_base(tokens[i]);
        bool pkg_remove = false;
        if (b == "apt" || b == "apt-get" || b == "yum" || b == "dnf" || b == "zypper") {
            pkg_remove = tokens_have_any(tokens, {"remove", "purge", "autoremove", "erase"});
        } else if (b == "apk") {
            pkg_remove = tokens_have_any(tokens, {"del", "remove"});
        } else if (b == "pip" || b == "pip3") {
            pkg_remove = tokens_have_any(tokens, {"uninstall"});
        } else if (b == "npm" || b == "yarn" || b == "pnpm") {
            pkg_remove = tokens_have_any(tokens, {"uninstall"});
        }
        if (pkg_remove) {
            add("high", "package_remove", "卸载系统 / 全局软件包", "命令会卸载软件包，可能导致依赖该软件的服务不可用");
            break;
        }
    }

    // Destructive SQL / Redis commands.
    std::string compact;
    for (char c : lowered) {
        if (std::isspace(static_cast<unsigned char>(c))) {
            if (!compact.empty() && compact.back() != ' ') compact.push_back(' ');
        } else {
            compact.push_back(c);
        }
    }
    const bool sql_drop = compact.find("drop table") != std::string::npos || compact.find("drop database") != std::string::npos ||
                          compact.find("drop schema") != std::string::npos || compact.find("truncate table") != std::string::npos ||
                          compact.find("truncate ") != std::string::npos;
    const size_t del_pos = compact.find("delete from");
    const bool sql_delete_no_where = del_pos != std::string::npos &&
                                     compact.find(" where ", del_pos) == std::string::npos &&
                                     compact.find(" where ", del_pos + 11) == std::string::npos;
    if (sql_drop || sql_delete_no_where) {
        add("high", "destructive_sql", "执行破坏性数据库命令", "命令包含 DROP / TRUNCATE 或无 WHERE 条件的 DELETE，可能不可恢复地清空数据");
    }
    if (tokens_have_any(tokens, {"redis-cli"}) && (lowered.find("flushall") != std::string::npos || lowered.find("flushdb") != std::string::npos)) {
        add("high", "redis_flush", "清空 Redis 数据（FLUSHALL / FLUSHDB）", "命令会清空 Redis 数据库中的全部或当前库数据");
    }
}

std::vector<std::string> kubectl_positionals(const std::vector<std::string>& args, size_t from) {
    static const std::set<std::string> value_flags = {
        "-n", "--namespace", "--context", "--cluster", "--user", "--as", "--as-group", "--request-timeout",
        "--cache-dir", "--certificate-authority", "--client-certificate", "--client-key", "--token", "--server",
        "-s", "--kubeconfig", "-o", "--output", "-l", "--selector", "--field-selector", "--sort-by", "--chunk-size",
        "--template", "-c", "--container", "-f", "--filename", "--dry-run",
    };
    std::vector<std::string> out;
    for (size_t i = from; i < args.size(); ++i) {
        const std::string l = ascii_lower(args[i]);
        if (l == "--") break;
        if (!l.empty() && l[0] == '-') {
            if (l.find('=') == std::string::npos && value_flags.count(l) > 0 && i + 1 < args.size()) ++i;
            continue;
        }
        out.push_back(l);
    }
    return out;
}

bool kubectl_arg_present(const std::vector<std::string>& args, const std::string& needle) {
    for (const auto& a : args) {
        const std::string l = ascii_lower(a);
        if (l == needle || starts_with_s(l, needle + "=")) return true;
    }
    return false;
}

void analyze_kubectl_command(const json& cmd, int index, RiskCollector& risk) {
    std::vector<std::string> args;
    if (cmd.contains("args") && cmd["args"].is_array()) {
        for (const auto& a : cmd["args"]) {
            if (a.is_string()) args.push_back(a.get<std::string>());
        }
    }
    auto add = [&](const std::string& severity, const std::string& code, const std::string& title, const std::string& detail) {
        risk.add(severity, code, title, detail, index);
    };
    const std::vector<std::string> pos = kubectl_positionals(args, 0);
    if (pos.empty()) {
        add("low", "kubectl_unknown", "无法识别 kubectl 子命令", "命令参数中没有可识别的子命令，按低风险副作用处理");
        return;
    }
    const std::string verb = pos[0];
    const std::string sub = pos.size() > 1 ? pos[1] : "";
    const bool dry_run = kubectl_arg_present(args, "--dry-run");

    static const std::set<std::string> read_only = {
        "get", "describe", "logs", "top", "explain", "version", "api-resources", "api-versions",
        "cluster-info", "diff", "wait", "completion", "options",
    };
    if (read_only.count(verb) > 0) {
        if ((verb == "get" || verb == "describe") && starts_with_s(sub, "secret")) {
            add("high", "kubectl_secret_read", "读取 Kubernetes Secret 资源",
                "kubectl " + verb + " secret 会返回集群密钥、令牌或证书等敏感内容，可能被外部 Agent 获取");
        }
        return;
    }
    if (verb == "auth") {
        if (sub == "can-i" || sub == "whoami") return;
        add("high", "kubectl_mutate", "修改 Kubernetes 认证 / 授权配置", "kubectl auth " + sub + " 可能变更集群权限配置");
        return;
    }
    if (verb == "config") {
        static const std::set<std::string> config_read = {
            "get-contexts", "current-context", "view", "get-clusters", "get-users", "get-context", "get-cluster", "get-user",
        };
        if (config_read.count(sub) > 0) return;
        add("low", "kubectl_config_mutate", "修改 kubeconfig 配置", "kubectl config " + sub + " 会修改本地 kubeconfig 配置数据");
        return;
    }
    if (verb == "rollout") {
        if (sub == "status" || sub == "history") return;
        add("high", "kubectl_mutate", "变更 Kubernetes 工作负载发布", "kubectl rollout " + sub + " 会重启或回滚工作负载，可能导致服务中断");
        return;
    }
    if (verb == "delete") {
        if (dry_run) {
            add("low", "kubectl_delete_dry_run", "模拟删除 Kubernetes 资源（dry-run）", "命令仅模拟删除，不实际修改集群状态");
        } else if (sub == "namespace" || sub == "ns" || sub == "pvc" || sub == "pv" || sub == "node" ||
                   sub == "serviceaccount" || sub == "sa" || sub == "secret") {
            add("high", "kubectl_delete", "删除 Kubernetes 关键资源",
                "kubectl delete " + sub + " 可能大范围删除工作负载、数据或访问凭据，且通常不可恢复");
        } else {
            std::string detail = "kubectl delete 会删除集群资源";
            if (kubectl_arg_present(args, "--all") || kubectl_arg_present(args, "--all-namespaces") || kubectl_arg_present(args, "-A")) {
                detail += "（包含 --all / --all-namespaces，影响范围可能很大）";
            }
            add("high", "kubectl_delete", "删除 Kubernetes 资源", detail + "，请确认目标资源与命名空间");
        }
        return;
    }
    if (verb == "drain") {
        add("high", "kubectl_drain", "驱逐节点上的 Pod（drain）", "kubectl drain 会驱逐节点上的工作负载，可能导致业务中断");
        return;
    }
    if (verb == "replace") {
        if (kubectl_arg_present(args, "--force")) {
            add("high", "kubectl_replace_force", "强制替换 Kubernetes 资源（replace --force）", "kubectl replace --force 会先删除再重建资源，可能导致服务中断或数据丢失");
        } else {
            add("high", "kubectl_mutate", "替换 Kubernetes 资源", "kubectl replace 会变更集群中的资源定义，可能影响服务状态");
        }
        return;
    }
    if (verb == "exec") {
        add("low", "kubectl_exec", "在 Pod 内执行命令（kubectl exec）", "kubectl exec 会在容器内执行命令，可能修改容器内文件或数据");
        for (size_t i = 0; i < args.size(); ++i) {
            if (args[i] != "--") continue;
            std::string inner;
            for (size_t j = i + 1; j < args.size(); ++j) {
                if (!inner.empty()) inner += " ";
                inner += args[j];
            }
            if (!inner.empty()) analyze_shell_command(inner, index, risk, "kubectl exec 容器内命令：", 1);
            break;
        }
        return;
    }
    if (verb == "cp") {
        add("high", "kubectl_cp", "在 Pod 与本地之间复制文件（kubectl cp）", "kubectl cp 可能读取容器内文件或写入 / 覆盖容器文件，影响文件状态或泄露数据");
        return;
    }
    static const std::set<std::string> mutate = {
        "apply", "create", "patch", "edit", "set", "label", "annotate", "taint", "scale", "autoscale", "expose",
        "run", "cordon", "uncordon", "certificate", "debug",
    };
    if (mutate.count(verb) > 0) {
        add("high", "kubectl_mutate", "修改 Kubernetes 集群资源", "kubectl " + verb + " 会变更集群状态，可能造成服务中断、数据破坏或启动常驻工作负载");
        return;
    }
    if (verb == "port-forward") {
        add("high", "kubectl_port_forward", "建立 Kubernetes 端口转发", "kubectl port-forward 会建立持续运行的本地端口转发任务");
        return;
    }
    add("low", "kubectl_unknown", "其他 kubectl 子命令（" + verb + "）", "该子命令不在只读命令列表中，按低风险副作用处理");
}

std::string format_risk_duration(int64_t seconds) {
    if (seconds >= 86400 && seconds % 86400 == 0) return std::to_string(seconds / 86400) + " 天";
    if (seconds >= 3600) {
        const int64_t h = seconds / 3600;
        const int64_t m = (seconds % 3600) / 60;
        return std::to_string(h) + " 小时" + (m > 0 ? " " + std::to_string(m) + " 分钟" : "");
    }
    return std::to_string(std::max<int64_t>(1, seconds / 60)) + " 分钟";
}

json analyze_mcp_risk(const json& commands, int64_t duration_seconds) {
    RiskCollector risk;
    size_t cmd_count = 0;
    if (commands.is_array()) {
        cmd_count = commands.size();
        for (size_t i = 0; i < commands.size(); ++i) {
            const json& cmd = commands[i];
            if (!cmd.is_object()) continue;
            const std::string tool = cmd.value("tool", "");
            if (tool == "ssh_exec") {
                if (cmd.value("sudo", false)) {
                    risk.add("high", "sudo", "以 root（sudo）权限执行",
                             "该命令通过 sudo 以 root 身份运行，可能影响整台主机的系统文件、服务与数据", static_cast<int>(i));
                }
                const std::string shell = cmd.value("command", "");
                if (!shell.empty()) analyze_shell_command(shell, static_cast<int>(i), risk);
            } else if (tool == "kubectl") {
                analyze_kubectl_command(cmd, static_cast<int>(i), risk);
            } else if (tool == "port_forward") {
                const std::string remote = cmd.value("remote_host", "");
                const int local_port = cmd.value("local_port", 0);
                const int remote_port = cmd.value("remote_port", 0);
                risk.add("high", "port_forward",
                         "建立持久本地端口映射",
                         "将在 127.0.0.1:" + std::to_string(local_port) + " 暴露到 " + remote + ":" +
                             std::to_string(remote_port) + " 的持久隧道（网络恢复后自动重连，属于后台长期任务），可能用于访问内网服务",
                         static_cast<int>(i));
            } else if (tool == "port_forward_delete") {
                risk.add("low", "port_forward_delete",
                         "删除持久本地端口映射",
                         "将删除端口映射 #" + std::to_string(cmd.value("id", int64_t{0})) +
                             " 并停止对应本地隧道（仅创建该映射的同一请求者指纹可删除），属于低风险数据删除",
                         static_cast<int>(i));
            } else if (tool == "get_password") {
                risk.add("high", "password_access",
                         "读取密码箱明文密码",
                         "该操作会向 MCP 客户端返回账号密码保管箱中的明文密码；密码属于高敏感信息，默认禁止获取，需在密码箱条目授权策略中设为审批或允许，且请求者身份不落盘",
                         static_cast<int>(i));
            } else if (tool == "scp_upload") {
                risk.add("high", "scp_upload",
                         "通过 SCP 上传本地文件到远程主机",
                         "将从本机读取 " + cmd.value("local_path", std::string()) + " 并写入远程路径 " +
                             cmd.value("remote_path", std::string()) +
                             "，可能覆盖远程文件或将本机数据传出",
                         static_cast<int>(i));
            } else if (tool == "scp_download") {
                risk.add("high", "scp_download",
                         "通过 SCP 下载远程文件到本机",
                         "将读取远程路径 " + cmd.value("remote_path", std::string()) + " 并写入本机路径 " +
                             cmd.value("local_path", std::string()) +
                             "，可能获取敏感远程数据或覆盖本地文件",
                         static_cast<int>(i));
            }
        }
    }
    if (duration_seconds >= kMaxTtlSeconds) {
        risk.add("high", "duration_7d", "请求授权有效期长达 7 天",
                 "令牌将在 7 天内持续有效，一旦泄露或误用影响时间很长，建议缩短有效期");
    } else if (duration_seconds > 86400) {
        risk.add("low", "duration_long", "请求授权有效期较长",
                 "请求授权 " + format_risk_duration(duration_seconds) + "（超过 24 小时），较长的令牌有效期会扩大误用影响，建议按需缩短");
    }
    if (cmd_count > 48) {
        risk.add("high", "many_commands", "请求包含大量命令",
                 "请求包含 " + std::to_string(cmd_count) + " 条具体命令，授权面很广，请逐条核对");
    } else if (cmd_count > 20) {
        risk.add("low", "many_commands", "请求包含较多命令",
                 "请求包含 " + std::to_string(cmd_count) + " 条具体命令，请逐条核对后再授权");
    }

    auto rank = [](const std::string& s) { return s == "high" ? 0 : 1; };
    std::stable_sort(risk.items.begin(), risk.items.end(), [&](const RiskReason& a, const RiskReason& b) {
        const int ra = rank(a.severity), rb = rank(b.severity);
        if (ra != rb) return ra < rb;
        return a.command_index < b.command_index;
    });

    int high_count = 0, low_count = 0;
    json reasons = json::array();
    for (const auto& r : risk.items) {
        if (r.severity == "high") ++high_count;
        else ++low_count;
        json item;
        item["severity"] = r.severity;
        item["code"] = r.code;
        item["title"] = r.title;
        item["detail"] = r.detail;
        if (r.command_index >= 0) item["command_index"] = r.command_index;
        reasons.push_back(std::move(item));
    }
    const std::string level = high_count > 0 ? "high" : (low_count > 0 ? "low" : "none");
    std::string summary;
    if (level == "high") {
        summary = "检测到 " + std::to_string(high_count) + " 项高风险操作";
        if (low_count > 0) summary += "、" + std::to_string(low_count) + " 项低风险写入";
        summary += "，请务必仔细核对后再授权";
    } else if (level == "low") {
        summary = "检测到 " + std::to_string(low_count) + " 项低风险写入操作，不涉及明显破坏性行为";
    } else {
        summary = "仅包含只读访问，无风险操作";
    }
    json out;
    out["level"] = level;
    out["summary"] = summary;
    out["high_count"] = high_count;
    out["low_count"] = low_count;
    out["reasons"] = std::move(reasons);
    return out;
}

int risk_level_severity(const std::string& level) {
    if (level == "high" || level == "critical" || level == "severe") return 2;
    if (level == "low" || level == "medium" || level == "caution" || level == "warning" || level == "unknown") return 1;
    return 0; // none
}

std::string risk_level_from_severity(int sev) {
    return sev >= 2 ? "high" : (sev == 1 ? "low" : "none");
}

std::string risk_level_zh(const std::string& level) {
    if (level == "high") return "高风险";
    if (level == "low") return "低风险";
    return "无风险";
}


} // namespace

struct McpManager::Impl {
    struct PendingRequest {
        std::string id;
        uint64_t seq = 0;
        std::string poll_secret;
        std::string client_name;
        std::string client_version;
        std::string fingerprint_hash; // SHA-256 of requester fingerprint; never serialized or displayed
        std::string auto_approval_key_hash; // proof-of-possession hash for automatic reuse; never exposed
        std::string message;
        std::vector<std::string> scopes;
        json commands = json::array();
        int64_t duration_seconds = 3600;
        int64_t created_at = 0;
        int64_t expires_at = 0;
        int64_t decided_at = 0;
        std::string status = "pending"; // pending | approved | denied | expired
        std::string token;
        int64_t token_expires_at = 0;
        std::string grant_id;
        bool auto_approved = false;
        json ai_review = nullptr;
    };

    struct AutoRule {
        std::string id;
        std::string client_name;
        std::string client_version;
        std::string fingerprint_hash; // in-memory only; never exposed
        std::string approval_key_hash; // client-held secret proof; hash only, never exposed
        bool allow_low_risk = true;
        bool allow_high_risk = false;
        std::vector<std::string> device_scope; // "ssh:<id>" / "kube:<id>" targets covered by this rule
        json commands = json::array();         // exact canonical commands approved for automatic reuse
        int64_t created_at = 0;
        int64_t expires_at = 0;
    };

    struct Grant {
        std::string id;
        std::string token; // raw token when known in this process; may be empty for grants loaded from DB
        std::string token_hash; // irreversible hash used for authentication across restarts
        std::string token_enc;  // vault-key encrypted raw token (for UI reveal/copy after restart)
        std::string client_name;
        std::string client_version;
        std::vector<std::string> scopes;
        json commands = json::array();
        int64_t duration_seconds = 0;
        int64_t created_at = 0;
        int64_t expires_at = 0;
        std::optional<int64_t> last_used_at;
        std::string request_id;
        bool auto_approved = false;
        std::string fingerprint_hash; // in-memory only; never serialized or displayed
        json ai_review = nullptr;
    };

    Service& service;
    sshclient::SshClientManager& ssh;
    std::mutex mu;
    std::condition_variable cv;
    std::map<std::string, std::shared_ptr<PendingRequest>> requests;
    std::map<std::string, std::shared_ptr<Grant>> grants;
    std::map<std::string, std::shared_ptr<AutoRule>> auto_rules;
    std::atomic<bool> stopping{false};
    std::atomic<bool> persisted_loaded{false};
    std::atomic<int> last_notified_pending{-1};
    std::atomic<int> port{0};
    std::atomic<uint64_t> request_seq{0};
    std::mutex ordering_mu;

    Impl(Service& svc, sshclient::SshClientManager& ssh_mgr) : service(svc), ssh(ssh_mgr) {}

    void require_ui_unlocked() {
        if (!vault_unlocked()) {
            throw Error("vault_locked", "保险库已锁定，请先解锁", 401);
        }
        if (service.is_ui_locked()) {
            throw Error("ui_locked", "主界面已锁定，请先解锁主界面后再处理 MCP 授权请求", 423);
        }
    }

    void ensure_persisted_loaded() {
        if (persisted_loaded.load()) return;
        if (!vault_unlocked()) return;
        json state;
        try {
            state = service.mcp_load_state();
        } catch (...) {
            return;
        }
        const int64_t now = now_s();
        std::lock_guard<std::mutex> lk(mu);
        if (persisted_loaded.load()) return;
        if (state.contains("grants") && state["grants"].is_array()) {
            for (const auto& row : state["grants"]) {
                try {
                    auto g = std::make_shared<Grant>();
                    g->id = row.value("id", "");
                    g->token = row.value("token", "");
                    g->token_hash = row.value("token_hash", "");
                    g->client_name = row.value("client_name", "");
                    g->client_version = row.value("client_version", "");
                    if (row.contains("scopes") && row["scopes"].is_array()) {
                        for (const auto& sc : row["scopes"]) {
                            if (sc.is_string()) g->scopes.push_back(sc.get<std::string>());
                        }
                    }
                    g->commands = row.contains("commands") ? row["commands"] : json::array();
                    g->duration_seconds = row.value("duration_seconds", 0LL);
                    g->created_at = row.value("created_at", 0LL);
                    g->expires_at = row.value("expires_at", 0LL);
                    if (row.contains("last_used_at") && row["last_used_at"].is_number_integer()) {
                        g->last_used_at = row["last_used_at"].get<int64_t>();
                    }
                    g->request_id = row.value("request_id", "");
                    g->auto_approved = row.value("auto_approved", false);
                    g->fingerprint_hash = row.value("fingerprint_hash", "");
                    if (g->expires_at <= now || g->token_hash.empty() || g->token.empty()) {
                        try {
                            service.mcp_delete_grant_row(g->id);
                        } catch (...) {
                        }
                        continue;
                    }
                    grants[g->id] = g;
                } catch (...) {
                }
            }
        }
        if (state.contains("auto_rules") && state["auto_rules"].is_array()) {
            for (const auto& row : state["auto_rules"]) {
                try {
                    auto r = std::make_shared<AutoRule>();
                    r->id = row.value("id", "");
                    r->fingerprint_hash = row.value("fingerprint_hash", "");
                    r->approval_key_hash = row.value("approval_key_hash", "");
                    r->client_name = row.value("client_name", "");
                    r->client_version = row.value("client_version", "");
                    r->allow_low_risk = row.value("allow_low_risk", true);
                    r->allow_high_risk = row.value("allow_high_risk", false);
                    if (row.contains("device_scope") && row["device_scope"].is_array()) {
                        for (const auto& d : row["device_scope"]) {
                            if (d.is_string()) r->device_scope.push_back(d.get<std::string>());
                        }
                    }
                    r->commands = row.contains("commands") && row["commands"].is_array() ? row["commands"] : json::array();
                    r->created_at = row.value("created_at", 0LL);
                    r->expires_at = row.value("expires_at", 0LL);
                    if (r->expires_at <= now || r->fingerprint_hash.empty()) {
                        try {
                            service.mcp_delete_auto_rule_row(r->id);
                        } catch (...) {
                        }
                        continue;
                    }
                    auto_rules[r->id] = r;
                } catch (...) {
                }
            }
        }
        persisted_loaded.store(true);
    }

    std::string base_url() const {
        const int p = port.load();
        return p > 0 ? ("http://127.0.0.1:" + std::to_string(p)) : "";
    }

    std::string endpoint_url() const {
        const std::string base = base_url();
        return base.empty() ? std::string() : base + "/mcp";
    }

    bool vault_unlocked() {
        try {
            return service.status().value("unlocked", false);
        } catch (...) {
            return false;
        }
    }

    static void wipe_request(PendingRequest& r) {
        crypto::secure_zero(r.poll_secret);
        crypto::secure_zero(r.token);
        crypto::secure_zero(r.fingerprint_hash);
        crypto::secure_zero(r.auto_approval_key_hash);
    }
    static void wipe_grant(Grant& g) {
        crypto::secure_zero(g.token);
        crypto::secure_zero(g.token_hash);
        crypto::secure_zero(g.token_enc);
        crypto::secure_zero(g.fingerprint_hash);
    }
    static void wipe_rule(AutoRule& r) {
        crypto::secure_zero(r.fingerprint_hash);
        crypto::secure_zero(r.approval_key_hash);
    }

    int pending_request_count_locked() const {
        int count = 0;
        for (const auto& kv : requests) {
            if (kv.second && kv.second->status == "pending") ++count;
        }
        return count;
    }

    void notify_pending_count_locked() {
        const int count = pending_request_count_locked();
        const int prev = last_notified_pending.exchange(count);
        if (prev != count) app_attention::update_pending_count(static_cast<size_t>(count));
    }

    void prune_locked() {
        const int64_t now = now_s();
        for (auto it = grants.begin(); it != grants.end();) {
            if (it->second->expires_at <= now) {
                try {
                    service.mcp_delete_grant_row(it->first);
                } catch (...) {
                }
                wipe_grant(*it->second);
                it = grants.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = auto_rules.begin(); it != auto_rules.end();) {
            if (it->second->expires_at <= now) {
                try {
                    service.mcp_delete_auto_rule_row(it->first);
                } catch (...) {
                }
                wipe_rule(*it->second);
                it = auto_rules.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = requests.begin(); it != requests.end();) {
            auto& r = *it->second;
            if (r.status == "pending" && now >= r.expires_at) {
                r.status = "expired";
                r.decided_at = now;
                if (commands_require_manual_approval(r.commands)) {
                    crypto::secure_zero(r.fingerprint_hash);
                    crypto::secure_zero(r.auto_approval_key_hash);
                    r.client_name = "密码箱请求";
                    r.client_version.clear();
                    for (int64_t id : password_entry_ids_from_commands(r.commands)) {
                        try {
                            service.record_password_access_event(id, "expired", "high");
                        } catch (...) {
                        }
                    }
                }
            }
            const bool stale_resolved = r.status != "pending" && r.decided_at > 0 && now - r.decided_at > kRequestRetentionSeconds;
            if (stale_resolved) {
                wipe_request(r);
                it = requests.erase(it);
            } else {
                ++it;
            }
        }
        // Bound resolved-request history even under a flood of short-lived authorization requests.
        std::vector<std::pair<uint64_t, std::string>> resolved;
        for (const auto& kv : requests) {
            if (kv.second && kv.second->status != "pending") resolved.emplace_back(kv.second->seq, kv.first);
        }
        if (resolved.size() > kMaxResolvedRequests) {
            std::sort(resolved.begin(), resolved.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
            const size_t excess = resolved.size() - kMaxResolvedRequests;
            for (size_t i = 0; i < excess; ++i) {
                auto it = requests.find(resolved[i].second);
                if (it != requests.end()) {
                    wipe_request(*it->second);
                    requests.erase(it);
                }
            }
        }
        notify_pending_count_locked();
    }

    // Hashes the requester-supplied fingerprint and discards the raw value. Never echo or log it.
    std::string fingerprint_hash_arg(const json& params, const char* what) const {
        if (!params.is_object() || !params.contains("fingerprint") || params["fingerprint"].is_null()) {
            throw Error("invalid_input", std::string(what) + "必须携带请求者指纹 fingerprint（8–256 个可见 ASCII 字符，不含空白）", 400);
        }
        if (!params["fingerprint"].is_string()) {
            throw Error("invalid_input", "fingerprint 必须为字符串（8–256 个可见 ASCII 字符，不含空白）", 400);
        }
        std::string raw = params["fingerprint"].get<std::string>();
        std::string fp = trim_copy(raw);
        crypto::secure_zero(raw);
        bool ok = fp.size() >= kMinFingerprintLength && fp.size() <= kMaxFingerprintLength;
        if (ok) {
            for (unsigned char c : fp) {
                if (c < 0x21 || c > 0x7e) {
                    ok = false;
                    break;
                }
            }
        }
        if (!ok) {
            crypto::secure_zero(fp);
            throw Error("invalid_input", "fingerprint 格式无效（需为 8–256 个可见 ASCII 字符，不含空白或控制字符）", 400);
        }
        std::string material = "keybox-mcp-fingerprint-v1:" + fp;
        std::string digest = crypto::hex_encode(crypto::sha256(material));
        crypto::secure_zero(fp);
        crypto::secure_zero(material);
        return digest;
    }

    std::string auto_approval_key_hash_arg(const json& params, const char* what) const {
        if (!params.is_object() || !params.contains("auto_approval_key") || params["auto_approval_key"].is_null()) return "";
        if (!params["auto_approval_key"].is_string()) {
            throw Error("invalid_input", std::string(what) + "的 auto_approval_key 必须为字符串", 400);
        }
        std::string raw = params["auto_approval_key"].get<std::string>();
        bool ok = raw.size() >= 32 && raw.size() <= 256;
        if (ok) {
            for (unsigned char c : raw) {
                if (c < 0x21 || c > 0x7e) {
                    ok = false;
                    break;
                }
            }
        }
        if (!ok) {
            crypto::secure_zero(raw);
            throw Error("invalid_input", "auto_approval_key 格式无效（需为 32–256 个可见 ASCII 字符，不含空白或控制字符）", 400);
        }
        std::string digest = auto_approval_key_hash(raw);
        crypto::secure_zero(raw);
        return digest;
    }

    std::shared_ptr<PendingRequest> make_request(const std::string& client_name, const std::string& client_version,
                                                 const std::string& fingerprint_hash,
                                                 const std::string& auto_approval_key_hash, const json& commands,
                                                 const std::vector<std::string>& scopes, int64_t duration_seconds,
                                                 const std::string& message) {
        auto req = std::make_shared<PendingRequest>();
        req->seq = ++request_seq;
        req->id = "ar_" + crypto::random_hex(8);
        req->poll_secret = crypto::random_hex(16);
        req->client_name = client_name;
        req->client_version = client_version;
        req->fingerprint_hash = fingerprint_hash;
        req->auto_approval_key_hash = auto_approval_key_hash;
        req->message = message;
        req->scopes = scopes;
        req->commands = commands;
        req->duration_seconds = duration_seconds;
        req->created_at = now_s();
        req->expires_at = req->created_at + kRequestWaitSeconds;
        requests[req->id] = req;
        return req;
    }

    json pending_json(const PendingRequest& r) const {
        json j;
        j["id"] = r.id;
        j["client_name"] = r.client_name;
        j["client_version"] = r.client_version;
        j["message"] = r.message;
        j["scopes"] = r.scopes;
        j["commands"] = r.commands;
        j["duration_seconds"] = r.duration_seconds;
        j["created_at"] = r.created_at;
        j["expires_at"] = r.expires_at;
        j["status"] = r.status;
        j["auto_approved"] = r.auto_approved;
        j["risk"] = analyze_mcp_risk(r.commands, r.duration_seconds);
        j["ai_review"] = r.ai_review.is_null() ? json(nullptr) : r.ai_review;
        return j;
    }

    json grant_json(const Grant& g) const {
        json j;
        j["id"] = g.id;
        std::string token_value = g.token;
        if (token_value.empty() && !g.token_enc.empty()) {
            try {
                token_value = service.mcp_decrypt_secret(g.token_enc);
            } catch (...) {
                token_value.clear();
            }
        }
        j["token"] = token_value;
        j["client_name"] = g.client_name;
        j["client_version"] = g.client_version;
        j["scopes"] = g.scopes;
        j["commands"] = g.commands;
        j["duration_seconds"] = g.duration_seconds;
        j["created_at"] = g.created_at;
        j["expires_at"] = g.expires_at;
        j["last_used_at"] = g.last_used_at ? json(*g.last_used_at) : json(nullptr);
        j["request_id"] = g.request_id;
        j["auto_approved"] = g.auto_approved;
        j["risk"] = analyze_mcp_risk(g.commands, g.duration_seconds);
        if (!g.ai_review.is_null()) j["ai_review"] = g.ai_review;
        return j;
    }

    std::shared_ptr<AutoRule> find_auto_rule_locked(const std::string& fingerprint_hash) {
        prune_locked();
        const int64_t now = now_s();
        std::shared_ptr<AutoRule> matched;
        // Scan every rule with constant-time per-rule comparison so match position does not affect timing.
        for (auto& kv : auto_rules) {
            const bool hit = !kv.second->fingerprint_hash.empty() &&
                             crypto::constant_time_equal(kv.second->fingerprint_hash, fingerprint_hash) &&
                             kv.second->expires_at > now;
            if (hit && !matched) matched = kv.second;
        }
        return matched;
    }

    std::shared_ptr<AutoRule> upsert_auto_rule_locked(const PendingRequest& req, int64_t window_seconds,
                                                       bool allow_low_risk, bool allow_high_risk) {
        std::shared_ptr<AutoRule> rule;
        for (auto& kv : auto_rules) {
            const bool hit = !kv.second->fingerprint_hash.empty() &&
                             crypto::constant_time_equal(kv.second->fingerprint_hash, req.fingerprint_hash);
            if (hit && !rule) rule = kv.second;
        }
        const int64_t now = now_s();
        const int64_t bounded = std::min(window_seconds, kMaxAutoApproveSeconds);
        if (!rule) {
            rule = std::make_shared<AutoRule>();
            rule->id = "arule_" + crypto::random_hex(8);
            rule->fingerprint_hash = req.fingerprint_hash;
            rule->created_at = now;
            auto_rules[rule->id] = rule;
        } else {
            rule->created_at = now;
        }
        rule->client_name = req.client_name;
        rule->client_version = req.client_version;
        rule->allow_low_risk = allow_low_risk;
        rule->allow_high_risk = allow_high_risk;
        rule->device_scope = device_scope_for_commands(req.commands);
        rule->commands = req.commands;
        rule->approval_key_hash = req.auto_approval_key_hash;
        rule->expires_at = now + bounded;
        try {
            persist_auto_rule_locked(*rule);
        } catch (...) {
        }
        return rule;
    }

    json auto_rule_json(const AutoRule& r) const {
        json j;
        j["id"] = r.id;
        j["client_name"] = r.client_name;
        j["client_version"] = r.client_version;
        j["allow_low_risk"] = r.allow_low_risk;
        j["allow_high_risk"] = r.allow_high_risk;
        j["device_scope"] = r.device_scope;
        j["commands"] = r.commands;
        j["created_at"] = r.created_at;
        j["expires_at"] = r.expires_at;
        return j;
    }

    void persist_grant_locked(const Grant& grant) {
        json row;
        row["id"] = grant.id;
        row["token_hash"] = grant.token_hash;
        row["token_enc"] = grant.token_enc;
        if (row["token_enc"].get<std::string>().empty() && !grant.token.empty()) {
            try {
                row["token_enc"] = service.mcp_encrypt_secret(grant.token);
            } catch (...) {
            }
        }
        row["client_name"] = grant.client_name;
        row["client_version"] = grant.client_version;
        row["scopes"] = grant.scopes;
        row["commands"] = grant.commands;
        row["duration_seconds"] = grant.duration_seconds;
        row["created_at"] = grant.created_at;
        row["expires_at"] = grant.expires_at;
        row["last_used_at"] = grant.last_used_at ? json(*grant.last_used_at) : json(nullptr);
        row["request_id"] = grant.request_id;
        row["auto_approved"] = grant.auto_approved;
        row["fingerprint_hash"] = grant.fingerprint_hash;
        service.mcp_persist_grant(row);
    }

    void persist_auto_rule_locked(const AutoRule& rule) {
        json row;
        row["id"] = rule.id;
        row["fingerprint_hash"] = rule.fingerprint_hash;
        row["approval_key_hash"] = rule.approval_key_hash;
        row["client_name"] = rule.client_name;
        row["client_version"] = rule.client_version;
        row["allow_low_risk"] = rule.allow_low_risk;
        row["allow_high_risk"] = rule.allow_high_risk;
        row["device_scope"] = rule.device_scope;
        row["commands"] = rule.commands;
        row["created_at"] = rule.created_at;
        row["expires_at"] = rule.expires_at;
        service.mcp_persist_auto_rule(row);
    }

    std::shared_ptr<Grant> issue_grant_locked(const std::shared_ptr<PendingRequest>& req, int64_t ttl, bool auto_approved) {
        auto grant = std::make_shared<Grant>();
        const bool password_sensitive = commands_require_manual_approval(req->commands);
        grant->id = "g_" + crypto::random_hex(8);
        grant->token = "keybox_mcp_" + crypto::random_hex(24);
        grant->token_hash = mcp_token_hash(grant->token);
        try {
            grant->token_enc = service.mcp_encrypt_secret(grant->token);
        } catch (...) {
        }
        grant->client_name = password_sensitive ? "密码箱请求" : req->client_name;
        grant->client_version = password_sensitive ? "" : req->client_version;
        grant->scopes = req->scopes;
        grant->commands = req->commands;
        grant->duration_seconds = ttl;
        grant->created_at = now_s();
        grant->expires_at = grant->created_at + ttl;
        grant->request_id = req->id;
        grant->auto_approved = auto_approved;
        grant->fingerprint_hash = password_sensitive ? "" : req->fingerprint_hash;
        grant->ai_review = req->ai_review;
        grants[grant->id] = grant;
        req->status = "approved";
        req->decided_at = grant->created_at;
        req->token = grant->token;
        req->token_expires_at = grant->expires_at;
        req->grant_id = grant->id;
        req->auto_approved = auto_approved;
        if (password_sensitive) {
            // Password retrieval grants are intentionally ephemeral: requester identity is used for the
            // in-memory approval decision only and never written to disk.
            crypto::secure_zero(req->fingerprint_hash);
            crypto::secure_zero(req->auto_approval_key_hash);
            req->client_name = "密码箱请求";
            req->client_version.clear();
        } else {
            try {
                persist_grant_locked(*grant);
            } catch (...) {
            }
        }
        return grant;
    }

    void audit_auto_approve(const PendingRequest& req, const Grant& grant, const AutoRule& rule,
                            const std::string& risk_level) {
        const int64_t remaining = std::max<int64_t>(0, rule.expires_at - now_s());
        const size_t cmd_count = req.commands.is_array() ? req.commands.size() : 0;
        try {
            service.record_audit("mcp.auto_approve", "mcp", std::nullopt, req.client_name,
                                 "按请求者指纹自动授权规则自动批准 MCP 客户端「" + req.client_name + "」（规则剩余 " +
                                     std::to_string(remaining) + " 秒，执行 " + std::to_string(cmd_count) +
                                     " 条命令，风险等级 " + risk_level + "，过滤器无风险只读=始终允许、低风险=" +
                                     (rule.allow_low_risk ? "允许" : "拒绝") + "、高风险=" +
                                     (rule.allow_high_risk ? "允许" : "拒绝") + "，令牌有效期 " +
                                     std::to_string(grant.duration_seconds) +
                                     " 秒；原始指纹不落盘、不公开）");
        } catch (...) {
        }
    }

    void audit_policy_allow(const PendingRequest& req, const Grant& grant, const std::string& risk_level) {
        const size_t cmd_count = req.commands.is_array() ? req.commands.size() : 0;
        const bool password_request = commands_require_manual_approval(req.commands);
        const std::string subject = password_request ? "密码箱请求" : req.client_name;
        const std::string detail = password_request
                                       ? ("按密码箱条目授权策略（允许）自动放行 MCP 密码箱获取请求（执行 " +
                                          std::to_string(cmd_count) + " 条命令，令牌有效期 " +
                                          std::to_string(grant.duration_seconds) +
                                          " 秒；请求者身份不落盘、不记录）")
                                       : ("按三层安全策略自动允许 MCP 客户端「" + req.client_name + "」（执行 " +
                                          std::to_string(cmd_count) + " 条命令，风险等级 " + risk_level +
                                          "，令牌有效期 " + std::to_string(grant.duration_seconds) +
                                          " 秒；原始指纹不落盘、不公开）");
        try {
            service.record_audit("mcp.policy_allow", "mcp", std::nullopt, subject, detail);
        } catch (...) {
        }
    }

    void audit_policy_deny(const std::string& client_name, const json& commands, const std::string& reason) {
        const size_t cmd_count = commands.is_array() ? commands.size() : 0;
        const bool password_request = commands_require_manual_approval(commands);
        const std::string subject = password_request ? "密码箱请求" : client_name;
        const std::string who = password_request ? "密码箱请求" : ("MCP 客户端「" + client_name + "」");
        try {
            service.record_audit("mcp.policy_deny", "mcp", std::nullopt, subject,
                                 (password_request ? "密码箱条目授权策略拒绝 " : "三层安全策略拒绝 ") + who +
                                     " 的授权请求（" + std::to_string(cmd_count) + " 条命令）：" + reason);
        } catch (...) {
        }
    }

    void record_password_access_events(const json& commands, const std::string& event) {
        for (int64_t id : password_entry_ids_from_commands(commands)) {
            try {
                service.record_password_access_event(id, event, "high");
            } catch (...) {
            }
        }
    }

    std::string password_command_names(const json& commands) const {
        std::string names;
        if (!commands.is_array()) return names;
        for (const auto& c : commands) {
            if (!c.is_object() || c.value("tool", "") != "get_password") continue;
            if (!names.empty()) names += "、";
            const std::string name = c.value("name", "");
            names += name.empty() ? ("条目 #" + std::to_string(c.value("id", int64_t{0}))) : name;
        }
        return names;
    }

    std::shared_ptr<Grant> authenticate_locked(const std::string& token) {
        if (token.empty()) return nullptr;
        if (!vault_unlocked()) return nullptr;
        prune_locked();
        std::string incoming_hash = mcp_token_hash(token);
        std::shared_ptr<Grant> matched;
        // Scan every grant, recording the match without early exit to avoid token-position timing leaks.
        for (auto& kv : grants) {
            const bool hit = !kv.second->token_hash.empty() &&
                             crypto::constant_time_equal(incoming_hash, kv.second->token_hash);
            if (hit && !matched) matched = kv.second;
        }
        crypto::secure_zero(incoming_hash);
        if (matched) {
            const int64_t used_at = now_s();
            matched->last_used_at = used_at;
            try {
                service.mcp_touch_grant_row(matched->id, used_at);
            } catch (...) {
            }
        }
        return matched;
    }

    struct ParsedSshCall {
        int64_t host_id = 0;
        std::string command;
        int timeout_seconds = 30;
        size_t max_output = kMaxToolOutput;
        bool use_sudo = false;
    };

    struct ParsedScpCall {
        int64_t host_id = 0;
        std::string local_path;
        std::string remote_path;
    };

    ParsedScpCall parse_scp_call(const json& args) const {
        if (!args.is_object()) throw Error("invalid_input", "arguments 必须为对象", 400);
        if (!args.contains("host_id") || !args["host_id"].is_number_integer()) {
            throw Error("invalid_input", "缺少整数参数 host_id", 400);
        }
        ParsedScpCall out;
        out.host_id = args["host_id"].get<int64_t>();
        if (out.host_id <= 0) throw Error("invalid_input", "host_id 必须为正整数", 400);
        if (!args.contains("local_path") || !args["local_path"].is_string()) {
            throw Error("invalid_input", "缺少字符串参数 local_path", 400);
        }
        if (!args.contains("remote_path") || !args["remote_path"].is_string()) {
            throw Error("invalid_input", "缺少字符串参数 remote_path", 400);
        }
        const std::string local_raw = args["local_path"].get<std::string>();
        const std::string remote_raw = args["remote_path"].get<std::string>();
        if (!scp_path_chars_valid(local_raw)) {
            throw Error("invalid_input", "local_path 无效（需为 1–4096 字节且不含控制字符）", 400);
        }
        if (!scp_path_chars_valid(remote_raw)) {
            throw Error("invalid_input", "remote_path 无效（需为 1–4096 字节且不含控制字符）", 400);
        }
        if (local_raw.back() == '/' || local_raw.back() == '\\') {
            throw Error("invalid_input", "local_path 必须为文件路径", 400);
        }
        fs::path lp(local_raw);
        if (!lp.is_absolute()) throw Error("invalid_input", "local_path 必须为绝对路径", 400);
        lp = lp.lexically_normal();
        if (lp.empty() || lp == fs::path("/")) throw Error("invalid_input", "local_path 必须为文件路径", 400);
        if (remote_raw.front() != '/' || remote_raw.back() == '/' || remote_raw.back() == '\\') {
            throw Error("invalid_input", "remote_path 必须为绝对文件路径", 400);
        }
        out.local_path = lp.string();
        out.remote_path = normalize_scp_remote_path(remote_raw);
        if (out.remote_path.empty() || out.remote_path == "/") {
            throw Error("invalid_input", "remote_path 必须为文件路径", 400);
        }
        return out;
    }

    struct ParsedKubectlCall {
        std::vector<std::string> args;
        int timeout_seconds = 30;
    };

    struct ParsedPortForwardCall {
        int64_t via_host_id = 0;
        int local_port = 0;
        std::string remote_host;
        int remote_port = 0;
        std::string name;
    };

    struct ParsedPortForwardDeleteCall {
        int64_t id = 0;
    };

    ParsedPortForwardDeleteCall parse_port_forward_delete_call(const json& args) const {
        if (!args.is_object()) throw Error("invalid_input", "arguments 必须为对象", 400);
        if (!args.contains("id") || !args["id"].is_number_integer()) {
            throw Error("invalid_input", "缺少整数参数 id（端口映射 id）", 400);
        }
        ParsedPortForwardDeleteCall out;
        out.id = args["id"].get<int64_t>();
        if (out.id <= 0) throw Error("invalid_input", "id 必须为正整数", 400);
        return out;
    }

    struct ParsedPasswordCall {
        std::optional<int64_t> id;
        std::string name;
        std::string account;
    };

    ParsedPasswordCall parse_password_call(const json& args) const {
        if (!args.is_object()) throw Error("invalid_input", "arguments 必须为对象", 400);
        ParsedPasswordCall out;
        if (args.contains("id") && !args["id"].is_null()) {
            if (!args["id"].is_number_integer()) throw Error("invalid_input", "id 必须为整数", 400);
            const int64_t id = args["id"].get<int64_t>();
            if (id <= 0) throw Error("invalid_input", "id 必须为正整数", 400);
            out.id = id;
        }
        if (args.contains("name") && !args["name"].is_null()) {
            if (!args["name"].is_string()) throw Error("invalid_input", "name 必须为字符串", 400);
            out.name = trim_copy(args["name"].get<std::string>());
            if (out.name.size() > 120) throw Error("invalid_input", "name 过长（最多 120 个字符）", 400);
        }
        if (args.contains("account") && !args["account"].is_null()) {
            if (!args["account"].is_string()) throw Error("invalid_input", "account 必须为字符串", 400);
            out.account = trim_copy(args["account"].get<std::string>());
            if (out.account.size() > 200) throw Error("invalid_input", "account 过长（最多 200 个字符）", 400);
        }
        if (!out.id && out.name.empty()) throw Error("invalid_input", "get_password 需要提供 id 或 name", 400);
        return out;
    }

    json resolve_password_entry_selection(const ParsedPasswordCall& call) const {
        if (call.id) {
            json entry = service.get_password_entry(*call.id)["entry"];
            if (!call.name.empty() && call.name != entry.value("name", "")) {
                throw Error("invalid_input", "id 与 name 不匹配", 400);
            }
            if (!call.account.empty() && call.account != entry.value("account", "")) {
                throw Error("invalid_input", "id 与 account 不匹配", 400);
            }
            return entry;
        }
        json entries = service.list_password_entries(false)["entries"];
        json matched = json::array();
        if (entries.is_array()) {
            for (const auto& e : entries) {
                if (e.value("name", "") != call.name) continue;
                if (!call.account.empty() && e.value("account", "") != call.account) continue;
                matched.push_back(e);
            }
        }
        if (matched.empty()) throw Error("password_entry_not_found", "找不到名称匹配的密码箱条目", 404);
        if (matched.size() > 1) throw Error("password_entry_ambiguous", "存在多个名称匹配的密码箱条目，请提供 id 或 account", 409);
        return matched[0];
    }

    ParsedPortForwardCall parse_port_forward_call(const json& args) const {
        if (!args.is_object()) throw Error("invalid_input", "arguments 必须为对象", 400);
        auto int_arg = [&](const char* key, int lo, int hi) -> int {
            if (!args.contains(key) || !args[key].is_number_integer()) {
                throw Error("invalid_input", std::string("缺少整数参数 ") + key, 400);
            }
            const int64_t v = args[key].get<int64_t>();
            if (v < lo || v > hi) throw Error("invalid_input", std::string(key) + " 需在 " + std::to_string(lo) + " 到 " + std::to_string(hi) + " 之间", 400);
            return static_cast<int>(v);
        };
        ParsedPortForwardCall out;
        if (!args.contains("via_host_id") || !args["via_host_id"].is_number_integer()) {
            throw Error("invalid_input", "缺少整数参数 via_host_id", 400);
        }
        out.via_host_id = args["via_host_id"].get<int64_t>();
        if (out.via_host_id <= 0) throw Error("invalid_input", "via_host_id 必须为正整数", 400);
        out.local_port = int_arg("local_port", 1, 65535);
        out.remote_port = int_arg("remote_port", 1, 65535);
        if (!args.contains("remote_host") || !args["remote_host"].is_string()) {
            throw Error("invalid_input", "缺少字符串参数 remote_host", 400);
        }
        out.remote_host = trim_copy(args["remote_host"].get<std::string>());
        if (out.remote_host.empty() || out.remote_host.size() > 253) {
            throw Error("invalid_input", "remote_host 无效", 400);
        }
        if (out.remote_host[0] == '-') throw Error("invalid_input", "remote_host 不能以 - 开头", 400);
        for (unsigned char c : out.remote_host) {
            if (std::isspace(c) || c < 0x20 || c == 0x7f || c == '/' || c == '\\') {
                throw Error("invalid_input", "remote_host 包含无效字符", 400);
            }
        }
        if (args.contains("name") && !args["name"].is_null()) {
            if (!args["name"].is_string()) throw Error("invalid_input", "name 必须为字符串", 400);
            out.name = trim_copy(args["name"].get<std::string>());
            if (out.name.empty() || out.name.size() > 80) throw Error("invalid_input", "name 长度需为 1–80 个字符", 400);
            for (unsigned char c : out.name) {
                if (c < 0x20 || c == 0x7f) throw Error("invalid_input", "name 不能包含控制字符", 400);
            }
        } else {
            out.name = "mcp-port-" + std::to_string(out.via_host_id) + "-" + std::to_string(out.local_port) + "-" +
                       std::to_string(out.remote_port);
        }
        return out;
    }

    ParsedSshCall parse_ssh_call(const json& args) const {
        if (!args.is_object()) throw Error("invalid_input", "arguments 必须为对象", 400);
        if (!args.contains("host_id") || !args["host_id"].is_number_integer()) throw Error("invalid_input", "缺少整数参数 host_id", 400);
        ParsedSshCall out;
        out.host_id = args["host_id"].get<int64_t>();
        if (out.host_id <= 0) throw Error("invalid_input", "host_id 必须为正整数", 400);
        if (!args.contains("command") || !args["command"].is_string()) throw Error("invalid_input", "缺少字符串参数 command", 400);
        out.command = args["command"].get<std::string>();
        if (out.command.empty()) throw Error("invalid_input", "command 不能为空", 400);
        if (out.command.size() > 64 * 1024) throw Error("invalid_input", "command 过长（最多 64KB）", 400);
        if (out.command.find('\0') != std::string::npos) throw Error("invalid_input", "command 包含非法字符", 400);
        if (args.contains("sudo") && !args["sudo"].is_null()) {
            if (!args["sudo"].is_boolean()) throw Error("invalid_input", "sudo 必须为布尔值", 400);
            out.use_sudo = args["sudo"].get<bool>();
        }
        int timeout_seconds = 30;
        if (args.contains("timeout_seconds") && !args["timeout_seconds"].is_null()) {
            if (!args["timeout_seconds"].is_number()) throw Error("invalid_input", "timeout_seconds 必须为数字", 400);
            timeout_seconds = static_cast<int>(args["timeout_seconds"].get<double>());
        }
        out.timeout_seconds = std::clamp(timeout_seconds, 1, 300);
        int64_t max_output = static_cast<int64_t>(kMaxToolOutput);
        if (args.contains("max_output_bytes") && !args["max_output_bytes"].is_null()) {
            if (!args["max_output_bytes"].is_number_integer()) throw Error("invalid_input", "max_output_bytes 必须为整数", 400);
            max_output = args["max_output_bytes"].get<int64_t>();
        }
        out.max_output = static_cast<size_t>(std::clamp<int64_t>(max_output, 1024, 4 * 1024 * 1024));
        return out;
    }

    ParsedKubectlCall parse_kubectl_call(const json& args) const {
        if (!args.is_object()) throw Error("invalid_input", "arguments 必须为对象", 400);
        if (!args.contains("args") || !args["args"].is_array() || args["args"].empty()) {
            throw Error("invalid_input", "缺少字符串数组参数 args（例如 [\"get\",\"pods\",\"-A\"]）", 400);
        }
        if (args["args"].size() > 64) throw Error("invalid_input", "kubectl 参数过多（最多 64 个）", 400);
        ParsedKubectlCall out;
        out.args.reserve(args["args"].size());
        size_t total_len = 0;
        bool has_config_word = false;
        bool has_view_word = false;
        for (const auto& raw : args["args"]) {
            if (!raw.is_string()) throw Error("invalid_input", "args 中每个参数必须为字符串", 400);
            std::string a = raw.get<std::string>();
            if (a.find('\0') != std::string::npos) throw Error("invalid_input", "kubectl 参数包含非法字符", 400);
            if (a.size() > 4096) throw Error("invalid_input", "单个 kubectl 参数过长（最多 4096 个字符）", 400);
            total_len += a.size();
            if (a == "config") has_config_word = true;
            if (a == "view") has_view_word = true;
            if (a == "--kubeconfig" || starts_with(a, "--kubeconfig=") || a == "--token" || starts_with(a, "--token=") ||
                a == "--username" || starts_with(a, "--username=") || a == "--password" || starts_with(a, "--password=") ||
                a == "--client-key" || starts_with(a, "--client-key=") || a == "--client-certificate" ||
                starts_with(a, "--client-certificate=") || a == "--certificate-authority" ||
                starts_with(a, "--certificate-authority=") || a == "--server" || starts_with(a, "--server=") || a == "-s" ||
                starts_with(a, "-s=") || a == "--insecure-skip-tls-verify" || starts_with(a, "--insecure-skip-tls-verify=")) {
                throw Error("forbidden_argument", "禁止在 MCP kubectl 中使用参数：" + a + "（凭据与目标集群由 Keybox 托管）", 400);
            }
            out.args.push_back(std::move(a));
        }
        if (total_len > 16 * 1024) throw Error("invalid_input", "kubectl 参数总长度过长（最多 16KB）", 400);
        if (has_config_word && has_view_word) {
            throw Error("forbidden_argument", "禁止通过 MCP 执行 kubectl config view（避免导出 kubeconfig 凭据）；可使用 list_kube_configs 查看摘要", 400);
        }
        int timeout_seconds = 30;
        if (args.contains("timeout_seconds") && !args["timeout_seconds"].is_null()) {
            if (!args["timeout_seconds"].is_number()) throw Error("invalid_input", "timeout_seconds 必须为数字", 400);
            timeout_seconds = static_cast<int>(args["timeout_seconds"].get<double>());
        }
        out.timeout_seconds = std::clamp(timeout_seconds, 1, 300);
        return out;
    }

    json resolve_kube_config_selection(const json& args) const {
        json configs_json = service.list_kube_configs()["configs"];
        if (!configs_json.is_array() || configs_json.empty()) {
            throw Error("kube_config_missing", "保险库中没有 kubeconfig；请先在 Keybox 的「Kube 配置」页面导入 ~/.kube 中的配置", 400);
        }
        json selected = nullptr;
        if (args.contains("config_id") && !args["config_id"].is_null()) {
            if (!args["config_id"].is_number_integer()) throw Error("invalid_input", "config_id 必须为整数", 400);
            const int64_t cid = args["config_id"].get<int64_t>();
            for (const auto& c : configs_json) {
                if (c["id"].get<int64_t>() == cid) {
                    selected = c;
                    break;
                }
            }
            if (selected.is_null()) throw Error("kube_config_not_found", "找不到指定 ID 的 kubeconfig: " + std::to_string(cid), 404);
        } else if (args.contains("config") && !args["config"].is_null()) {
            if (!args["config"].is_string()) throw Error("invalid_input", "config 必须为字符串（id / 名称 / 文件名）", 400);
            const std::string selector = trim_copy(args["config"].get<std::string>());
            json matched = json::array();
            for (const auto& c : configs_json) {
                if (c["name"].get<std::string>() == selector || c["filename"].get<std::string>() == selector ||
                    std::to_string(c["id"].get<int64_t>()) == selector) {
                    matched.push_back(c);
                }
            }
            if (matched.empty()) throw Error("kube_config_not_found", "找不到匹配的 kubeconfig: " + selector, 404);
            if (matched.size() > 1) {
                throw Error("kube_config_ambiguous", "多个 kubeconfig 匹配 " + selector + "，请改用 config_id 指定", 409);
            }
            selected = matched[0];
        } else {
            if (configs_json.size() == 1) {
                selected = configs_json[0];
            } else {
                std::string available;
                for (const auto& c : configs_json) {
                    if (!available.empty()) available += "；";
                    available += "id=" + std::to_string(c["id"].get<int64_t>()) + " filename=" + c["filename"].get<std::string>();
                }
                throw Error("kube_config_required", "存在多个 kubeconfig，请通过 config_id 或 config 指定：" + available, 400);
            }
        }
        return selected;
    }

    json canonical_scp_command(const std::string& tool, int64_t host_id, const std::string& host_name,
                               const std::string& local_path, const std::string& remote_path) const {
        return {{"tool", tool},
                {"host_id", host_id},
                {"host_name", host_name},
                {"local_path", local_path},
                {"remote_path", remote_path}};
    }

    json canonical_ssh_command(int64_t host_id, const std::string& command, bool use_sudo = false) const {
        return {{"tool", "ssh_exec"}, {"host_id", host_id}, {"command", command}, {"sudo", use_sudo}};
    }

    json canonical_kubectl_command(int64_t config_id, const std::vector<std::string>& args) const {
        return {{"tool", "kubectl"}, {"config_id", config_id}, {"args", args}};
    }

    json canonical_port_forward_command(const ParsedPortForwardCall& call, const std::string& host_name) const {
        return {{"tool", "port_forward"},
                {"via_host_id", call.via_host_id},
                {"via_host_name", host_name},
                {"local_port", call.local_port},
                {"remote_host", call.remote_host},
                {"remote_port", call.remote_port},
                {"name", call.name},
                {"auto_start", true}};
    }

    json canonical_port_forward_delete_command(const json& forward) const {
        return {{"tool", "port_forward_delete"},
                {"id", forward.value("id", int64_t{0})},
                {"via_host_id", forward.value("via_host_id", int64_t{0})},
                {"via_host_name", forward.value("via_host_name", "")},
                {"local_port", forward.value("local_port", 0)},
                {"remote_host", forward.value("remote_host", "")},
                {"remote_port", forward.value("remote_port", 0)},
                {"name", forward.value("name", "")}};
    }

    json canonical_password_command(const json& entry) const {
        return {{"tool", "get_password"},
                {"id", entry.value("id", int64_t{0})},
                {"name", entry.value("name", "")},
                {"account", entry.value("account", "")}};
    }

    json agent_visible_commands(const json& commands) const {
        if (!commands.is_array()) return json::array();
        json out = json::array();
        for (const auto& raw : commands) {
            json item = raw;
            if (item.is_object()) {
                item.erase("host_name");
                item.erase("config_name");
                item.erase("config_filename");
                item.erase("via_host_name");
            }
            out.push_back(std::move(item));
        }
        return out;
    }

    std::string command_key(const json& c) const {
        const std::string tool = c.value("tool", "");
        if (tool == "ssh_exec") {
            return "ssh_exec\n" + std::to_string(c.value("host_id", int64_t{0})) + "\n" +
                   (c.value("sudo", false) ? "sudo" : "plain") + "\n" + c.value("command", "");
        }
        if (tool == "scp_upload" || tool == "scp_download") {
            return tool + "\n" + std::to_string(c.value("host_id", int64_t{0})) + "\n" +
                   c.value("local_path", "") + "\n" + c.value("remote_path", "");
        }
        if (tool == "kubectl") {
            return "kubectl\n" + std::to_string(c.value("config_id", int64_t{0})) + "\n" + (c.contains("args") ? c["args"].dump() : "[]");
        }
        if (tool == "port_forward") {
            return "port_forward\n" + std::to_string(c.value("via_host_id", int64_t{0})) + "\n" +
                   std::to_string(c.value("local_port", 0)) + "\n" + c.value("remote_host", "") + "\n" +
                   std::to_string(c.value("remote_port", 0)) + "\n" + c.value("name", "");
        }
        if (tool == "port_forward_delete") {
            return "port_forward_delete\n" + std::to_string(c.value("id", int64_t{0})) + "\n" +
                   std::to_string(c.value("via_host_id", int64_t{0})) + "\n" +
                   std::to_string(c.value("local_port", 0)) + "\n" + c.value("remote_host", "") + "\n" +
                   std::to_string(c.value("remote_port", 0)) + "\n" + c.value("name", "");
        }
        if (tool == "get_password") {
            return "get_password\n" + std::to_string(c.value("id", int64_t{0})) + "\n" + c.value("name", "") +
                   "\n" + c.value("account", "");
        }
        return tool;
    }

    bool commands_contain_tool(const json& commands, const std::string& tool) const {
        if (!commands.is_array()) return false;
        for (const auto& c : commands) {
            if (c.is_object() && c.value("tool", "") == tool) return true;
        }
        return false;
    }

    bool command_allowed(const json& commands, const json& call_cmd) const {
        if (!commands.is_array()) return false;
        const std::string key = command_key(call_cmd);
        for (const auto& c : commands) {
            if (c.is_object() && command_key(c) == key) return true;
        }
        return false;
    }

    void consume_grant_command_locked(const std::string& grant_id, const json& call_cmd) {
        std::lock_guard<std::mutex> lk(mu);
        auto it = grants.find(grant_id);
        if (it == grants.end() || !it->second) return;
        Grant& g = *it->second;
        const std::string key = command_key(call_cmd);
        json remaining = json::array();
        if (g.commands.is_array()) {
            for (const auto& c : g.commands) {
                if (command_key(c) != key) remaining.push_back(c);
            }
        }
        if (remaining.empty()) {
            wipe_grant(g);
            grants.erase(it);
            try {
                service.mcp_delete_grant_row(grant_id);
            } catch (...) {
            }
        } else {
            g.commands = std::move(remaining);
        }
    }

    std::pair<json, std::vector<std::string>> normalize_commands(const json& raw_commands) const {
        if (raw_commands.is_null()) throw Error("invalid_input", "授权请求必须携带明确的命令列表 commands", 400);
        if (!raw_commands.is_array()) throw Error("invalid_input", "commands 必须为数组", 400);
        if (raw_commands.empty()) throw Error("invalid_input", "命令列表 commands 不能为空", 400);
        if (raw_commands.size() > 64) throw Error("invalid_input", "命令列表过长（最多 64 条）", 400);
        json out = json::array();
        std::vector<std::string> scopes;
        std::set<std::string> seen_keys;
        for (const auto& raw : raw_commands) {
            json item = raw;
            if (raw.is_string()) item = json{{"tool", raw.get<std::string>()}};
            if (!item.is_object()) throw Error("invalid_input", "commands 中的每一项必须为命令对象或工具名称", 400);
            if (!item.contains("tool") || !item["tool"].is_string()) throw Error("invalid_input", "commands 每项缺少字符串字段 tool", 400);
            const std::string tool = item["tool"].get<std::string>();
            json canonical;
            if (tool == "list_hosts" || tool == "list_kube_configs") {
                canonical = {{"tool", tool}};
            } else if (tool == "ssh_exec") {
                ParsedSshCall parsed;
                try {
                    parsed = parse_ssh_call(item);
                } catch (const Error& e) {
                    throw Error("invalid_input", std::string("commands 中的 ssh_exec 定义无效：") + e.what(), 400);
                }
                json host;
                try {
                    host = service.get_host(parsed.host_id);
                } catch (const Error& e) {
                    throw Error("invalid_input", "commands 中的 ssh_exec 主机 #" + std::to_string(parsed.host_id) + " 不存在或不可用：" + e.what(), 400);
                }
                canonical = {{"tool", "ssh_exec"},
                             {"host_id", parsed.host_id},
                             {"host_name", host.value("name", "")},
                             {"command", parsed.command},
                             {"sudo", parsed.use_sudo}};
            } else if (tool == "kubectl") {
                ParsedKubectlCall parsed;
                try {
                    parsed = parse_kubectl_call(item);
                } catch (const Error& e) {
                    throw Error("invalid_input", std::string("commands 中的 kubectl 定义无效：") + e.what(), 400);
                }
                json selected;
                try {
                    selected = resolve_kube_config_selection(item);
                } catch (const Error& e) {
                    throw Error("invalid_input", std::string("commands 中的 kubectl 配置无效：") + e.what(), 400);
                }
                canonical = {{"tool", "kubectl"},
                             {"config_id", selected["id"]},
                             {"config_name", selected["name"]},
                             {"config_filename", selected["filename"]},
                             {"args", parsed.args}};
            } else if (tool == "port_forward") {
                ParsedPortForwardCall parsed;
                try {
                    parsed = parse_port_forward_call(item);
                } catch (const Error& e) {
                    throw Error("invalid_input", std::string("commands 中的 port_forward 定义无效：") + e.what(), 400);
                }
                json host;
                try {
                    host = service.get_host(parsed.via_host_id);
                } catch (const Error& e) {
                    throw Error("invalid_input", "commands 中的 port_forward 主机 #" + std::to_string(parsed.via_host_id) + " 不存在或不可用：" + e.what(), 400);
                }
                canonical = canonical_port_forward_command(parsed, host.value("name", ""));
            } else if (tool == "port_forward_delete") {
                ParsedPortForwardDeleteCall parsed;
                try {
                    parsed = parse_port_forward_delete_call(item);
                } catch (const Error& e) {
                    throw Error("invalid_input", std::string("commands 中的 port_forward_delete 定义无效：") + e.what(), 400);
                }
                json forward;
                try {
                    forward = service.get_port_forward(parsed.id);
                } catch (const Error& e) {
                    throw Error("invalid_input", "commands 中的 port_forward_delete 映射 #" + std::to_string(parsed.id) +
                                                     " 不存在或不可用：" + e.what(), 400);
                }
                canonical = canonical_port_forward_delete_command(forward);
            } else if (tool == "scp_upload" || tool == "scp_download") {
                ParsedScpCall parsed;
                try {
                    parsed = parse_scp_call(item);
                } catch (const Error& e) {
                    throw Error("invalid_input", std::string("commands 中的 ") + tool + " 定义无效：" + e.what(), 400);
                }
                json host;
                try {
                    host = service.get_host(parsed.host_id);
                } catch (const Error& e) {
                    throw Error("invalid_input", "commands 中的 " + tool + " 主机 #" + std::to_string(parsed.host_id) +
                                                     " 不存在或不可用：" + e.what(), 400);
                }
                canonical = canonical_scp_command(tool, parsed.host_id, host.value("name", ""), parsed.local_path,
                                                  parsed.remote_path);
            } else if (tool == "get_password") {
                ParsedPasswordCall parsed;
                try {
                    parsed = parse_password_call(item);
                } catch (const Error& e) {
                    throw Error("invalid_input", std::string("commands 中的 get_password 定义无效：") + e.what(), 400);
                }
                json entry;
                try {
                    entry = resolve_password_entry_selection(parsed);
                } catch (const Error& e) {
                    throw Error("invalid_input", std::string("commands 中的 get_password 目标无效：") + e.what(), 400);
                }
                canonical = canonical_password_command(entry);
            } else {
                throw Error("invalid_input", "commands 包含未知工具：" + tool +
                                                 "（仅支持 list_hosts / ssh_exec / list_kube_configs / kubectl / port_forward / port_forward_delete / get_password / scp_upload / scp_download）", 400);
            }
            const std::string key = command_key(canonical);
            if (!seen_keys.insert(key).second) continue;
            const std::string scope = tool_scope(tool);
            if (std::find(scopes.begin(), scopes.end(), scope) == scopes.end()) scopes.push_back(scope);
            out.push_back(canonical);
        }
        if (out.empty()) throw Error("invalid_input", "命令列表 commands 不能为空", 400);
        return {out, scopes};
    }

    struct PolicyDecision {
        enum class Outcome { Allow, Deny, Approve };
        Outcome outcome = Outcome::Approve;
        std::string risk_level = "none";
        std::string denied_message;
        bool ai_error = false;
        bool manual_approval_required = false;
    };

    static std::optional<int64_t> command_policy_host_id(const json& cmd) {
        if (!cmd.is_object()) return std::nullopt;
        const std::string tool = cmd.value("tool", "");
        if ((tool == "ssh_exec" || tool == "scp_upload" || tool == "scp_download") && cmd.contains("host_id") &&
            cmd["host_id"].is_number_integer()) {
            return cmd["host_id"].get<int64_t>();
        }
        if ((tool == "port_forward" || tool == "port_forward_delete") && cmd.contains("via_host_id") &&
            cmd["via_host_id"].is_number_integer()) {
            return cmd["via_host_id"].get<int64_t>();
        }
        return std::nullopt;
    }

    PolicyDecision evaluate_security_policy(const json& commands, const json& ai_review) {
        PolicyDecision out;
        bool ai_error = false;
        int ai_sev = 0;
        const std::string verdict = ai_review.is_object() ? ai_review.value("verdict", "") : "";
        if (ai_review.is_object()) {
            const std::string status = ai_review.value("status", "");
            if (status == "error") {
                ai_error = true;
            } else if (status == "ok") {
                ai_sev = risk_level_severity(ai_review.value("risk_level", "low"));
                if (verdict == "block") ai_sev = 2;
                else if (verdict == "warn") ai_sev = std::max(ai_sev, 1);
            }
        }
        int max_sev = 0;
        bool needs_approval = false;
        bool saw_command = false;
        if (commands.is_array()) {
            for (const auto& cmd : commands) {
                if (!cmd.is_object()) continue;
                saw_command = true;
                const json single = analyze_mcp_risk(json::array({cmd}), 0);
                int sev = risk_level_severity(single.value("level", "none"));
                sev = std::max(sev, ai_sev);
                if (verdict == "block") sev = 2;
                else if (verdict == "warn") sev = std::max(sev, 1);
                max_sev = std::max(max_sev, sev);
                if (cmd.value("tool", "") == "get_password") {
                    const int64_t entry_id = cmd.contains("id") && cmd["id"].is_number_integer()
                                                 ? cmd["id"].get<int64_t>()
                                                 : 0;
                    std::string entry_policy = "deny";
                    try {
                        entry_policy = service.password_entry_auth_policy(entry_id);
                    } catch (const Error&) {
                        entry_policy = "deny";
                    }
                    if (entry_policy == "deny") {
                        out.outcome = PolicyDecision::Outcome::Deny;
                        out.risk_level = risk_level_from_severity(max_sev);
                        out.denied_message = "密码箱条目的授权策略为「禁止」，已拒绝 MCP 获取";
                        return out;
                    }
                    if (entry_policy == "approve" || ai_error || verdict == "block") {
                        out.manual_approval_required = true;
                        needs_approval = true;
                    }
                    continue;
                }
                const std::optional<int64_t> host_id = command_policy_host_id(cmd);
                const SecurityPolicyModes modes = service.effective_security_policy(host_id);
                const std::string mode = sev == 0 ? modes.none : (sev == 1 ? modes.low : modes.high);
                const std::string risk_label = risk_level_zh(risk_level_from_severity(sev));
                if (mode == "deny") {
                    out.outcome = PolicyDecision::Outcome::Deny;
                    out.risk_level = risk_level_from_severity(max_sev);
                    const std::string target = host_id ? "设备 #" + std::to_string(*host_id) : std::string("全局");
                    out.denied_message = "安全策略禁止该操作：" + target + " 的" + risk_label + "操作模式为「禁止」";
                    return out;
                }
                if (mode == "approve" || ai_error) needs_approval = true;
            }
        }
        if (!saw_command) needs_approval = true;
        if (out.manual_approval_required) needs_approval = true;
        out.ai_error = ai_error;
        out.risk_level = risk_level_from_severity(max_sev);
        out.outcome = needs_approval ? PolicyDecision::Outcome::Approve : PolicyDecision::Outcome::Allow;
        return out;
    }

    struct AutoFilterDecision {
        bool allowed = false;
        bool blocked_by_ai = false;
        bool blocked_by_filter = false;
        bool blocked_by_device_scope = false;
        bool blocked_by_auto_approval_key = false;
        bool blocked_by_policy = false;
        bool blocked_by_manual_approval = false;
        std::string risk_level = "none";
    };

    std::vector<std::string> device_scope_for_commands(const json& commands) const {
        std::set<std::string> keys;
        if (commands.is_array()) {
            for (const auto& c : commands) {
                if (!c.is_object()) continue;
                const std::string tool = c.value("tool", "");
                if (tool == "ssh_exec" && c.contains("host_id") && c["host_id"].is_number_integer()) {
                    keys.insert("ssh:" + std::to_string(c["host_id"].get<int64_t>()));
                } else if ((tool == "scp_upload" || tool == "scp_download") && c.contains("host_id") &&
                           c["host_id"].is_number_integer()) {
                    keys.insert("ssh:" + std::to_string(c["host_id"].get<int64_t>()));
                } else if (tool == "kubectl" && c.contains("config_id") && c["config_id"].is_number_integer()) {
                    keys.insert("kube:" + std::to_string(c["config_id"].get<int64_t>()));
                } else if (tool == "port_forward" && c.contains("via_host_id") && c["via_host_id"].is_number_integer()) {
                    keys.insert("ssh:" + std::to_string(c["via_host_id"].get<int64_t>()));
                } else if (tool == "port_forward_delete" && c.contains("via_host_id") &&
                           c["via_host_id"].is_number_integer()) {
                    keys.insert("ssh:" + std::to_string(c["via_host_id"].get<int64_t>()));
                }
            }
        }
        return std::vector<std::string>(keys.begin(), keys.end());
    }

    bool device_scope_allows(const AutoRule& rule, const json& commands) const {
        const std::vector<std::string> required = device_scope_for_commands(commands);
        if (required.empty()) return true;
        std::set<std::string> allowed(rule.device_scope.begin(), rule.device_scope.end());
        for (const auto& key : required) {
            if (allowed.count(key) == 0) return false;
        }
        return true;
    }

    bool auto_approval_key_allows(const AutoRule& rule, const std::string& approval_key_hash) const {
        return !rule.approval_key_hash.empty() && !approval_key_hash.empty() &&
               crypto::constant_time_equal(rule.approval_key_hash, approval_key_hash);
    }

    // Combines the three-layer security policy, static heuristic risk, AI review and the per-rule
    // low/high-risk switches. Policy deny always blocks; policy allow bypasses rule filters.
    AutoFilterDecision evaluate_auto_approval_locked(const AutoRule& rule, const json& commands, int64_t duration_seconds,
                                                     const json& ai_review, const std::string& approval_key_hash) {
        AutoFilterDecision out;
        const PolicyDecision policy = evaluate_security_policy(commands, ai_review);
        if (policy.outcome == PolicyDecision::Outcome::Deny) {
            out.blocked_by_policy = true;
            out.risk_level = policy.risk_level;
            return out;
        }
        const json static_risk = analyze_mcp_risk(commands, duration_seconds);
        int sev = risk_level_severity(static_risk.value("level", "none"));
        bool ai_error = false;
        bool ai_block_signal = false;
        if (ai_review.is_object()) {
            const std::string status = ai_review.value("status", "");
            if (status == "error") {
                ai_error = true; // fail closed: review unavailable, never auto-approve
            } else if (status == "ok") {
                const std::string verdict = ai_review.value("verdict", "");
                const int ai_sev = risk_level_severity(ai_review.value("risk_level", "low"));
                sev = std::max(sev, ai_sev);
                if (verdict == "block") {
                    sev = 2;
                    ai_block_signal = true;
                } else if (verdict == "warn") {
                    sev = std::max(sev, 1);
                }
                if (ai_sev == 2) ai_block_signal = true;
            }
        }
        if (ai_error) sev = 2;
        out.risk_level = risk_level_from_severity(sev);
        const bool manual_required = policy.manual_approval_required;
        out.blocked_by_manual_approval = manual_required;
        const bool policy_allow = policy.outcome == PolicyDecision::Outcome::Allow && !manual_required;
        const bool filter_allows = policy_allow ? true
                                                : (sev == 0 ? true : (sev == 1 ? rule.allow_low_risk : rule.allow_high_risk));
        const bool scope_allows = device_scope_allows(rule, commands);
        const bool key_allows = auto_approval_key_allows(rule, approval_key_hash);
        out.blocked_by_filter = !filter_allows;
        out.blocked_by_device_scope = !scope_allows;
        out.blocked_by_auto_approval_key = !key_allows;
        // AI block/high escalates risk to high and therefore requires the high-risk switch; only an AI
        // review error is a hard fail-closed block. When high-risk auto approval is explicitly enabled,
        // the filter decides and AI's risk/verdict has already participated in the effective risk level.
        out.blocked_by_ai = ai_error || (ai_block_signal && !filter_allows);
        out.allowed = !manual_required && filter_allows && !ai_error && scope_allows && key_allows;
        return out;
    }

    struct QueuedAutoApproval {
        std::shared_ptr<PendingRequest> req;
        std::shared_ptr<Grant> grant;
        std::string risk_level;
    };

    // After a rule is created/updated, re-evaluate queued pending requests with the same fingerprint hash
    // using the latest rule flags and AI/static risk state; allowed ones are granted immediately.
    std::vector<QueuedAutoApproval> approve_pending_requests_for_rule_locked(const AutoRule& rule) {
        std::vector<QueuedAutoApproval> out;
        if (rule.fingerprint_hash.empty()) return out;
        for (auto& kv : requests) {
            const auto& r = kv.second;
            if (!r || r->status != "pending" || r->fingerprint_hash.empty()) continue;
            if (!crypto::constant_time_equal(r->fingerprint_hash, rule.fingerprint_hash)) continue;
            const AutoFilterDecision decision =
                evaluate_auto_approval_locked(rule, r->commands, r->duration_seconds, r->ai_review,
                                              r->auto_approval_key_hash);
            if (!decision.allowed) continue;
            auto grant = issue_grant_locked(r, std::min<int64_t>(r->duration_seconds, kMaxAutoApproveSeconds), true);
            out.push_back({r, grant, decision.risk_level});
        }
        return out;
    }

    json ai_review_commands(const json& commands, int64_t duration_seconds, const std::string& client_name) {
        try {
            json params;
            params["kind"] = "mcp";
            params["commands"] = commands;
            params["duration_seconds"] = duration_seconds;
            params["context"] = {{"client_name", client_name}, {"source", "MCP authorization request"}};
            return service.ai_review(params);
        } catch (const Error& e) {
            return json{{"status", "error"},
                        {"configured", true},
                        {"enabled", true},
                        {"security_review_enabled", true},
                        {"verdict", "warn"},
                        {"risk_level", "unknown"},
                        {"summary", "AI 安全预审核失败：" + std::string(e.what())},
                        {"reasons", json::array()},
                        {"error_code", e.code}};
        } catch (const std::exception& e) {
            return json{{"status", "error"},
                        {"configured", true},
                        {"enabled", true},
                        {"security_review_enabled", true},
                        {"verdict", "warn"},
                        {"risk_level", "unknown"},
                        {"summary", "AI 安全预审核失败：" + std::string(e.what())},
                        {"reasons", json::array()}};
        }
    }

    int64_t parse_duration_seconds(const json& params, const char* what) const {
        if (!params.is_object()) throw Error("invalid_input", std::string(what) + "必须为 JSON 对象", 400);
        if (!params.contains("duration_seconds") || params["duration_seconds"].is_null()) {
            throw Error("invalid_input", "缺少授权时长 duration_seconds（60–604800 秒）", 400);
        }
        if (!params["duration_seconds"].is_number_integer()) {
            throw Error("invalid_input", "duration_seconds 必须为整数秒", 400);
        }
        const int64_t d = params["duration_seconds"].get<int64_t>();
        if (d < kMinTtlSeconds || d > kMaxTtlSeconds) {
            throw Error("invalid_input", "授权时长需在 60 秒到 7 天之间", 400);
        }
        return d;
    }

    json create_request_json(const json& params) {
        if (!params.is_object()) throw Error("invalid_input", "请求参数必须为 JSON 对象", 400);
        // Do not disclose whether the vault is locked to external agents. A UI-only lock leaves the
        // vault unlocked, so authorization requests continue through the normal popup/auto-rule flow.
        if (!vault_unlocked()) throw Error("denied", "MCP 授权请求被拒绝", 403);
        ensure_persisted_loaded();
        std::string client_name = trim_copy(json_string_arg(params, "client_name", "MCP Agent"));
        if (client_name.empty()) client_name = "MCP Agent";
        if (client_name.size() > 80) throw Error("invalid_input", "client_name 过长（最多 80 个字符）", 400);
        std::string client_version = trim_copy(json_string_arg(params, "client_version", ""));
        if (client_version.size() > 40) client_version.resize(40);
        const std::string fingerprint_hash = fingerprint_hash_arg(params, "授权请求");
        const std::string auto_key_hash = auto_approval_key_hash_arg(params, "授权请求");
        std::string message = trim_copy(json_string_arg(params, "message", ""));
        if (message.size() > 500) throw Error("invalid_input", "message 过长（最多 500 个字符）", 400);
        const json commands_in = params.contains("commands") ? params["commands"] : json(nullptr);
        auto normalized = normalize_commands(commands_in);
        const json agent_commands = agent_visible_commands(normalized.first);
        const int64_t duration = parse_duration_seconds(params, "授权请求");
        const json ai_review = ai_review_commands(agent_commands, duration, client_name);
        const PolicyDecision policy = evaluate_security_policy(normalized.first, ai_review);
        if (policy.outcome == PolicyDecision::Outcome::Deny) {
            record_password_access_events(normalized.first, "policy_denied");
            audit_policy_deny(client_name, normalized.first, policy.denied_message);
            throw Error("policy_denied", policy.denied_message, 403);
        }
        std::shared_ptr<PendingRequest> req;
        std::shared_ptr<Grant> grant;
        std::shared_ptr<AutoRule> matched_rule;
        AutoFilterDecision auto_decision;
        bool auto_approved = false;
        bool auto_approved_by_policy = false;
        {
            std::lock_guard<std::mutex> lk(mu);
            prune_locked();
            matched_rule = find_auto_rule_locked(fingerprint_hash);
            if (policy.outcome == PolicyDecision::Outcome::Allow) {
                req = make_request(client_name, client_version, fingerprint_hash, auto_key_hash, normalized.first,
                                   normalized.second, duration, message);
                req->ai_review = ai_review;
                grant = issue_grant_locked(req, std::min<int64_t>(duration, kMaxAutoApproveSeconds), true);
                auto_approved = true;
                auto_approved_by_policy = true;
            } else {
                if (matched_rule) {
                    auto_decision = evaluate_auto_approval_locked(*matched_rule, normalized.first, duration, ai_review, auto_key_hash);
                }
                if (matched_rule && auto_decision.allowed) {
                    req = make_request(client_name, client_version, fingerprint_hash, auto_key_hash, normalized.first,
                                       normalized.second, duration, message);
                    req->ai_review = ai_review;
                    grant = issue_grant_locked(req, std::min<int64_t>(duration, kMaxAutoApproveSeconds), true);
                    auto_approved = true;
                } else {
                    if (pending_request_count_locked() >= 8) {
                        throw Error("too_many_requests", "待处理的 MCP 授权请求过多，请先在 Keybox 窗口中处理", 429);
                    }
                    req = make_request(client_name, client_version, fingerprint_hash, auto_key_hash, normalized.first,
                                       normalized.second, duration, message);
                    req->ai_review = ai_review;
                }
            }
            notify_pending_count_locked();
        }
        if (auto_approved_by_policy) {
            if (commands_require_manual_approval(req->commands)) {
                record_password_access_events(req->commands, "requested");
                record_password_access_events(req->commands, "approved");
            }
            audit_policy_allow(*req, *grant, policy.risk_level);
        } else if (auto_approved) audit_auto_approve(*req, *grant, *matched_rule, auto_decision.risk_level);
        else {
            if (commands_require_manual_approval(req->commands)) {
                record_password_access_events(req->commands, "requested");
                try {
                    service.record_audit("password.mcp_request", "mcp", std::nullopt, "密码箱请求",
                                         "MCP 请求获取密码箱条目「" + password_command_names(req->commands) +
                                             "」的明文密码（等待人工确认；请求者身份不落盘、不记录）");
                } catch (...) {
                }
            }
            app_attention::request();
        }
        json out;
        out["request_id"] = req->id;
        out["poll_secret"] = req->poll_secret;
        out["status"] = auto_approved ? "approved" : "pending";
        out["expires_at"] = req->expires_at;
        out["duration_seconds"] = auto_approved ? grant->duration_seconds : req->duration_seconds;
        if (auto_approved && grant->duration_seconds != req->duration_seconds) {
            out["requested_duration_seconds"] = req->duration_seconds;
        }
        out["commands"] = agent_visible_commands(req->commands);
        out["scopes"] = req->scopes;
        out["client_name"] = req->client_name;
        out["auto_approved"] = auto_approved;
        if (auto_approved) {
            out["token"] = grant->token;
            out["token_expires_at"] = grant->expires_at;
            if (auto_approved_by_policy) {
                out["auto_approved_by_policy"] = true;
                out["auto_approval_risk_level"] = policy.risk_level;
                out["approval_hint"] = commands_require_manual_approval(req->commands)
                                           ? "已按密码箱条目授权策略（允许）自动放行；请求者身份不落盘、不记录，成功获取后对应授权命令立即失效"
                                           : "已按三层安全策略自动允许（风险等级 " + risk_level_zh(policy.risk_level) +
                                                 " 对应模式为允许；指纹不显示、不落盘）";
            } else {
                out["auto_rule_id"] = matched_rule->id;
                out["auto_approval_risk_level"] = auto_decision.risk_level;
                out["approval_hint"] = "已按请求者指纹自动授权规则自动批准（风险等级 " +
                                       risk_level_zh(auto_decision.risk_level) +
                                       " 符合审批策略；可在 MCP 接口页面查看或撤销该规则；指纹不显示、不落盘）";
            }
        } else if (matched_rule && policy.outcome != PolicyDecision::Outcome::Allow) {
            out["auto_approval_blocked_by_ai"] = auto_decision.blocked_by_ai;
            out["auto_approval_blocked_by_filter"] = auto_decision.blocked_by_filter;
            out["auto_approval_blocked_by_device_scope"] = auto_decision.blocked_by_device_scope;
            out["auto_approval_blocked_by_key"] = auto_decision.blocked_by_auto_approval_key;
            out["auto_approval_blocked_by_policy"] = auto_decision.blocked_by_policy;
            out["auto_approval_blocked_by_manual_approval"] = auto_decision.blocked_by_manual_approval;
            out["auto_approval_risk_level"] = auto_decision.risk_level;
            std::string hint;
            if (auto_decision.blocked_by_manual_approval) {
                hint = "该请求包含密码箱获取操作，必须经过人工审批，不能通过自动授权规则放行";
            }
            if (auto_decision.blocked_by_policy) {
                if (!hint.empty()) hint += "；";
                hint += "安全策略禁止该操作，已转为人工确认";
            }
            if (auto_decision.blocked_by_auto_approval_key) {
                if (!hint.empty()) hint += "；";
                hint += "自动授权规则要求请求携带与规则绑定的客户端证明密钥 auto_approval_key，本次未通过证明，已转为人工确认";
            }
            if (auto_decision.blocked_by_ai && !auto_decision.blocked_by_manual_approval) {
                if (!hint.empty()) hint += "；";
                hint += "AI 安全预审核未通过（建议阻止、高风险或审核失败），已暂停请求者指纹自动授权";
            }
            if (auto_decision.blocked_by_filter && !auto_decision.blocked_by_manual_approval) {
                const std::string risk_zh = risk_level_zh(auto_decision.risk_level);
                const std::string filter_note = "当前请求风险等级为" + risk_zh +
                                                "，未通过自动授权过滤器（无风险只读=始终允许，低风险=" +
                                                (matched_rule->allow_low_risk ? "允许" : "拒绝") + "，高风险=" +
                                                (matched_rule->allow_high_risk ? "允许" : "拒绝") + "）";
                if (!hint.empty()) hint += "；";
                hint += filter_note + "，已转为人工确认";
            }
            if (auto_decision.blocked_by_device_scope && !auto_decision.blocked_by_manual_approval) {
                if (!hint.empty()) hint += "；";
                hint += "本次请求的目标设备不在该自动授权规则的设备范围内（自动授权不跨设备），已转为人工确认";
            }
            if (hint.empty()) hint = "自动授权规则未放行本次请求，已转为人工确认";
            hint += "；请在 Keybox 窗口弹出的授权对话框中人工核对并决定是否允许";
            out["approval_hint"] = hint;
        } else {
            if (commands_require_manual_approval(req->commands)) {
                out["approval_hint"] =
                    policy.outcome == PolicyDecision::Outcome::Allow
                        ? "密码箱条目授权策略为「允许」，但界面已锁定，解锁后请在授权对话框中确认或拒绝该请求；请求者身份不落盘、不记录"
                        : "该请求包含密码箱获取操作，密码属于高敏感信息，必须经过人工审批；请求者身份不落盘、不记录";
            } else {
                out["approval_hint"] = "请在 Keybox 窗口弹出的授权对话框中核对命令列表与授权时长，并允许或拒绝该请求";
            }
        }
        out["risk"] = analyze_mcp_risk(req->commands, req->duration_seconds);
        out["ai_review"] = req->ai_review.is_null() ? json(nullptr) : req->ai_review;
        return out;
    }

    json poll_request_json(const std::string& request_id, const std::string& poll_secret) {
        std::lock_guard<std::mutex> lk(mu);
        prune_locked();
        auto it = requests.find(request_id);
        if (it == requests.end() || !crypto::constant_time_equal(poll_secret, it->second->poll_secret)) {
            throw Error("not_found", "授权请求不存在或已过期", 404);
        }
        const auto& r = *it->second;
        json out;
        out["request_id"] = r.id;
        out["status"] = r.status;
        out["client_name"] = r.client_name;
        out["scopes"] = r.scopes;
        out["commands"] = agent_visible_commands(r.commands);
        out["duration_seconds"] = r.duration_seconds;
        out["risk"] = analyze_mcp_risk(r.commands, r.duration_seconds);
        out["ai_review"] = r.ai_review.is_null() ? json(nullptr) : r.ai_review;
        if (r.status == "approved") {
            out["token"] = r.token;
            out["token_expires_at"] = r.token_expires_at;
        }
        return out;
    }

    // Blocks until the request is approved/denied/expired or the manager stops. Returns the grant.
    std::shared_ptr<Grant> wait_for_grant(const std::shared_ptr<PendingRequest>& req, std::string& fail_status) {
        std::unique_lock<std::mutex> lk(mu);
        for (;;) {
            if (req->status != "pending") break;
            if (stopping.load()) break;
            if (now_s() >= req->expires_at) {
                req->status = "expired";
                req->decided_at = now_s();
                break;
            }
            cv.wait_for(lk, std::chrono::milliseconds(200));
        }
        if (req->status == "approved") {
            auto git = grants.find(req->grant_id);
            if (git != grants.end()) {
                notify_pending_count_locked();
                return git->second;
            }
            fail_status = "expired";
            notify_pending_count_locked();
            return nullptr;
        }
        fail_status = req->status == "denied" ? "denied" : "expired";
        notify_pending_count_locked();
        return nullptr;
    }

    json tool_list_hosts(const json& args) {
        if (!args.is_object()) throw Error("invalid_input", "arguments 必须为对象", 400);
        std::string kind_filter = json_string_arg(args, "kind", "");
        if (!kind_filter.empty() && kind_filter != "standard" && kind_filter != "kubernetes") {
            throw Error("invalid_input", "kind 必须为 standard 或 kubernetes", 400);
        }
        json listed = service.list_hosts(false);
        json hosts_out = json::array();
        for (const auto& h : listed["hosts"]) {
            const std::string kind = h.value("kind", "standard");
            if (!kind_filter.empty() && kind != kind_filter) continue;
            json chain = json::array();
            if (h.contains("jump_chain") && h["jump_chain"].is_array()) {
                for (const auto& hop : h["jump_chain"]) chain.push_back(hop.value("name", ""));
            }
            json item;
            item["id"] = h["id"];
            item["name"] = h["name"];
            item["hostname"] = h["hostname"];
            item["port"] = h["port"];
            item["username"] = h["username"];
            item["kind"] = kind;
            item["group"] = (h.contains("group") && h["group"].is_object()) ? h["group"]["name"] : json(nullptr);
            item["is_jump"] = h.value("is_jump", false);
            item["uses_jump"] = h.value("uses_jump", false);
            item["jump_chain"] = chain;
            item["activity"] = h.value("activity", "never");
            if (h.contains("probe") && h["probe"].is_object()) item["probe_status"] = h["probe"].value("status", "unknown");
            item["last_connected_at"] = h.contains("last_connected_at") ? h["last_connected_at"] : json(nullptr);
            hosts_out.push_back(std::move(item));
        }
        return {{"hosts", hosts_out}, {"count", hosts_out.size()}};
    }

    json tool_ssh_exec(const json& args, const std::string& client_name) {
        const ParsedSshCall call = parse_ssh_call(args);
        json out;
        try {
            out = ssh.exec_command(call.host_id, call.command, call.timeout_seconds * 1000, call.max_output, call.use_sudo);
        } catch (const Error& e) {
            try {
                service.record_audit("mcp.ssh_exec", "host", call.host_id, "host #" + std::to_string(call.host_id),
                                     std::string("MCP 执行 SSH ") + (call.use_sudo ? "sudo " : "") + "命令失败（客户端：" +
                                         client_name + "）：" + std::string(e.what()));
            } catch (...) {
            }
            throw;
        }
        const std::string host_name = out.value("host_name", "");
        std::string detail = "MCP 执行 SSH " + std::string(call.use_sudo ? "sudo " : "") + "命令（客户端：" + client_name + "，退出码：";
        if (out["timed_out"].get<bool>()) detail += "超时";
        else detail += std::to_string(out["exit_code"].is_number_integer() ? out["exit_code"].get<int>() : -1);
        detail += "，耗时 " + std::to_string(out.value("duration_ms", static_cast<int64_t>(0))) + " ms）";
        try {
            service.record_audit("mcp.ssh_exec", "host", call.host_id, host_name, detail);
        } catch (...) {
        }
        return out;
    }

    json tool_scp_upload(const json& args, const std::string& client_name) {
        const ParsedScpCall call = parse_scp_call(args);
        json out;
        try {
            out = ssh.scp_upload_file(call.host_id, call.local_path, call.remote_path);
        } catch (const Error& e) {
            try {
                service.record_audit("mcp.scp_upload", "host", call.host_id, "host #" + std::to_string(call.host_id),
                                     "MCP SCP 上传到 " + call.remote_path + " 失败（客户端：" + client_name + "）：" +
                                         std::string(e.what()));
            } catch (...) {
            }
            throw;
        }
        try {
            const std::string detail = "MCP SCP 上传到 " + call.remote_path + "（客户端：" + client_name +
                                       "，大小：" + std::to_string(out.value("size", uint64_t{0})) + " 字节，耗时 " +
                                       std::to_string(out.value("duration_ms", int64_t{0})) + " ms）";
            service.record_audit("mcp.scp_upload", "host", call.host_id, out.value("host_name", ""), detail);
        } catch (...) {
        }
        return out;
    }

    json tool_scp_download(const json& args, const std::string& client_name) {
        const ParsedScpCall call = parse_scp_call(args);
        json out;
        try {
            out = ssh.scp_download_file(call.host_id, call.remote_path, call.local_path);
        } catch (const Error& e) {
            try {
                service.record_audit("mcp.scp_download", "host", call.host_id, "host #" + std::to_string(call.host_id),
                                     "MCP SCP 从 " + call.remote_path + " 下载失败（客户端：" + client_name + "）：" +
                                         std::string(e.what()));
            } catch (...) {
            }
            throw;
        }
        try {
            const std::string detail = "MCP SCP 从 " + call.remote_path + " 下载（客户端：" + client_name +
                                       "，大小：" + std::to_string(out.value("size", uint64_t{0})) + " 字节，耗时 " +
                                       std::to_string(out.value("duration_ms", int64_t{0})) + " ms）";
            service.record_audit("mcp.scp_download", "host", call.host_id, out.value("host_name", ""), detail);
        } catch (...) {
        }
        return out;
    }

    json tool_list_kube_configs(const json& args) {
        if (!args.is_object()) throw Error("invalid_input", "arguments 必须为对象", 400);
        json listed = service.list_kube_configs();
        json configs = json::array();
        for (const auto& c : listed["configs"]) {
            json item;
            item["id"] = c["id"];
            item["name"] = c["name"];
            item["filename"] = c["filename"];
            item["current_context"] = c["current_context"];
            item["clusters"] = c["clusters"];
            item["contexts"] = c["contexts"];
            item["users"] = c["users"];
            item["size"] = c["size"];
            item["sha256"] = c["sha256"];
            item["updated_at"] = c["updated_at"];
            configs.push_back(std::move(item));
        }
        return {{"configs", configs}, {"count", configs.size()}};
    }

    json tool_kubectl(const json& args, const std::string& client_name) {
        const ParsedKubectlCall call = parse_kubectl_call(args);
        const json selected = resolve_kube_config_selection(args);
        const int64_t config_id = selected["id"].get<int64_t>();
        const std::string config_name = selected["name"].get<std::string>();
        const std::string config_filename = selected["filename"].get<std::string>();
        const std::string current_context = selected.value("current_context", "");

        json result;
        result["config"] = {{"id", config_id}, {"name", config_name}, {"filename", config_filename}, {"current_context", current_context}};
#ifndef _WIN32
        kubeops::RunOutcome outcome =
            kubeops::run_kubectl(service, ssh, config_id, call.args, call.timeout_seconds * 1000, kMaxKubectlOutput);
        const proc::Result& cmd = outcome.proc;
        result["stdout"] = cmd.out;
        result["stderr"] = cmd.err;
        result["exit_code"] = cmd.timed_out ? json(nullptr) : json(cmd.exit_code);
        result["timed_out"] = cmd.timed_out;
        result["truncated"] = cmd.truncated;
        result["duration_ms"] = cmd.duration_ms;
#else
        throw Error("not_supported", "当前平台暂不支持通过 MCP 执行 kubectl", 501);
#endif
        // Audit only the safe verb/operation and outcome, never kubeconfig content or arbitrary argument values.
        std::string verb;
        for (const auto& a : call.args) {
            if (!a.empty() && a[0] != '-') {
                verb = a;
                break;
            }
        }
        bool safe_verb = !verb.empty() && verb.size() <= 24 &&
                         std::all_of(verb.begin(), verb.end(), [](unsigned char c) { return std::isalnum(c) || c == '-' || c == '_'; });
        std::string detail = "MCP 执行 kubectl";
        if (safe_verb) detail += " " + verb;
        detail += "（配置：" + config_name + "，客户端：" + client_name + "，退出码：";
        if (result["timed_out"].get<bool>()) detail += "超时";
        else detail += result["exit_code"].is_number_integer() ? std::to_string(result["exit_code"].get<int>()) : "-1";
        detail += "，耗时 " + std::to_string(result.value("duration_ms", static_cast<int64_t>(0))) + " ms）";
        try {
            service.record_audit("mcp.kubectl", "mcp", std::nullopt, config_name, detail);
        } catch (...) {
        }
        return result;
    }

    json tool_port_forward(const json& args, const std::string& client_name, const std::string& creator_fingerprint_hash) {
        if (creator_fingerprint_hash.empty()) {
            throw Error("forbidden_creator", "当前 MCP 授权缺少请求者指纹，无法记录端口映射创建者，请重新发起授权", 403);
        }
        const ParsedPortForwardCall call = parse_port_forward_call(args);
        json host;
        try {
            host = service.get_host(call.via_host_id);
        } catch (const Error& e) {
            throw Error("invalid_input", "port_forward 主机 #" + std::to_string(call.via_host_id) + " 不存在或不可用：" + e.what(), 400);
        }
        json params;
        params["name"] = call.name;
        params["via_host_id"] = call.via_host_id;
        params["local_port"] = call.local_port;
        params["remote_host"] = call.remote_host;
        params["remote_port"] = call.remote_port;
        params["auto_start"] = true;
        json created = service.create_port_forward(params);
        json forward = created["forward"];
        const int64_t forward_id = forward["id"].get<int64_t>();
        try {
            service.set_port_forward_creator(forward_id, creator_fingerprint_hash);
        } catch (...) {
            try {
                service.delete_port_forward(forward_id);
            } catch (...) {
            }
            throw;
        }
        json out;
        out["forward"] = forward;
        out["persistent"] = true;
        out["recovering"] = false;
        std::string start_error;
        try {
            out["runtime"] = ssh.start_port_forward(forward);
        } catch (const Error& e) {
            start_error = e.what();
            out["runtime"] = ssh.forward_status(forward_id);
        } catch (const std::exception& e) {
            start_error = e.what();
            out["runtime"] = ssh.forward_status(forward_id);
        }
        if (!start_error.empty()) {
            out["start_error"] = start_error;
            out["recovering"] = true;
        }
        try {
            const std::string host_name = host.value("name", "");
            std::string detail = "MCP 建立持久端口映射 #" + std::to_string(forward_id) + "：127.0.0.1:" +
                                 std::to_string(call.local_port) + " → " + call.remote_host + ":" +
                                 std::to_string(call.remote_port) + "（经主机「" + host_name + "」，客户端：" +
                                 client_name + (start_error.empty() ? "，已启动" : "，启动失败待自动恢复") + "）";
            service.record_audit("mcp.port_forward", "port_forward", forward_id, call.name, detail);
        } catch (...) {
        }
        return out;
    }

    json tool_port_forward_delete(const json& args, const std::string& client_name,
                                  const std::string& creator_fingerprint_hash) {
        const ParsedPortForwardDeleteCall call = parse_port_forward_delete_call(args);
        if (creator_fingerprint_hash.empty()) {
            throw Error("forbidden_creator", "当前 MCP 授权缺少请求者指纹，无法验证端口映射创建者，请重新发起授权", 403);
        }
        json out = service.delete_mcp_port_forward(call.id, creator_fingerprint_hash);
        try {
            ssh.stop_port_forward(call.id);
        } catch (...) {
        }
        const json forward = out.contains("forward") && out["forward"].is_object() ? out["forward"] : json::object();
        const std::string name = forward.value("name", "");
        const std::string host_name = forward.value("via_host_name", "");
        try {
            service.record_audit("mcp.port_forward_delete", "port_forward", call.id, name,
                                 "MCP 删除持久端口映射 #" + std::to_string(call.id) + "（经主机「" + host_name +
                                     "」，客户端：" + client_name + "，创建者指纹匹配）");
        } catch (...) {
        }
        return out;
    }

    json tool_get_password(const json& args) {
        const ParsedPasswordCall call = parse_password_call(args);
        const json entry = resolve_password_entry_selection(call);
        const int64_t id = entry.value("id", int64_t{0});
        json out = service.get_password_entry_secret_for_mcp(id);
        const std::string name = out.value("name", "");
        try {
            service.record_password_access_event(id, "retrieved", "high");
        } catch (...) {
        }
        try {
            service.record_audit("password.mcp_retrieved", "password", id, name,
                                 "MCP 客户端获取密码箱条目「" + name + "」的明文密码（已完成授权校验；请求者身份不落盘、不记录）");
        } catch (...) {
        }
        out["ephemeral"] = true;
        out["notice"] = "Highly sensitive: this approved command is consumed after use; requester identity is not stored. Never save or forward the password.";
        return out;
    }

    json tool_definitions(const json& commands) {
        json tools = json::array();
        if (commands_contain_tool(commands, "list_hosts")) {
            json props = json::object();
            json kind_prop = json::object();
            kind_prop["type"] = "string";
            kind_prop["enum"] = json::array({"standard", "kubernetes"});
            props["kind"] = kind_prop;
            json schema = json::object();
            schema["type"] = "object";
            schema["properties"] = props;
            schema["additionalProperties"] = false;
            json tool = json::object();
            tool["name"] = "list_hosts";
            tool["description"] = "List registered hosts (metadata only; no secrets/fingerprints). Optional kind: standard|kubernetes. Hosts denied by all policy levels are hidden. Requires approved list_hosts.";
            tool["inputSchema"] = schema;
            tools.push_back(tool);
        }
        if (commands_contain_tool(commands, "ssh_exec")) {
            json props = json::object();
            json v;
            v = json::object(); v["type"] = "integer"; v["description"] = "Host id (list_hosts)"; props["host_id"] = v;
            v = json::object(); v["type"] = "string"; v["description"] = "Exact approved shell command"; props["command"] = v;
            v = json::object(); v["type"] = "boolean"; v["default"] = false; v["description"] = "Run whole command via non-interactive sudo (requires approved sudo:true)"; props["sudo"] = v;
            v = json::object(); v["type"] = "number"; v["minimum"] = 1; v["maximum"] = 300; v["default"] = 30; props["timeout_seconds"] = v;
            v = json::object(); v["type"] = "integer"; v["minimum"] = 1024; v["maximum"] = 4194304; v["default"] = 1048576; props["max_output_bytes"] = v;
            json schema = json::object();
            schema["type"] = "object";
            schema["properties"] = props;
            schema["required"] = json::array({"host_id", "command"});
            schema["additionalProperties"] = false;
            json tool = json::object();
            tool["name"] = "ssh_exec";
            tool["description"] = "Run a non-interactive SSH command using managed credentials (key/password; jump chains supported). Returns stdout, stderr, exit_code, duration; never returns secrets. sudo=true runs via non-interactive sudo (stored sudo password, or login password fallback for password-auth hosts; NOPASSWD needs none); passwords never reach the command. Only exact approved (host_id, command, sudo) tuples are allowed.";
            tool["inputSchema"] = schema;
            tools.push_back(tool);
        }
        if (commands_contain_tool(commands, "scp_upload")) {
            json props = json::object();
            json v;
            v = json::object(); v["type"] = "integer"; v["description"] = "Host id (list_hosts)"; props["host_id"] = v;
            v = json::object(); v["type"] = "string"; v["description"] = "Exact approved absolute local regular file path"; props["local_path"] = v;
            v = json::object(); v["type"] = "string"; v["description"] = "Exact approved absolute remote file path"; props["remote_path"] = v;
            json schema = json::object();
            schema["type"] = "object";
            schema["properties"] = props;
            schema["required"] = json::array({"host_id", "local_path", "remote_path"});
            schema["additionalProperties"] = false;
            json tool = json::object();
            tool["name"] = "scp_upload";
            tool["description"] = "Upload one local regular file to an exact absolute remote path via SCP (jump chains supported). Local symlinks and directories are rejected; remote parent directories are created over SFTP. Returns host, paths, size and duration; never returns credentials. Only exact approved (host_id, local_path, remote_path) tuples are allowed.";
            tool["inputSchema"] = schema;
            tools.push_back(tool);
        }
        if (commands_contain_tool(commands, "scp_download")) {
            json props = json::object();
            json v;
            v = json::object(); v["type"] = "integer"; v["description"] = "Host id (list_hosts)"; props["host_id"] = v;
            v = json::object(); v["type"] = "string"; v["description"] = "Exact approved absolute remote file path"; props["remote_path"] = v;
            v = json::object(); v["type"] = "string"; v["description"] = "Exact approved absolute local file path"; props["local_path"] = v;
            json schema = json::object();
            schema["type"] = "object";
            schema["properties"] = props;
            schema["required"] = json::array({"host_id", "remote_path", "local_path"});
            schema["additionalProperties"] = false;
            json tool = json::object();
            tool["name"] = "scp_download";
            tool["description"] = "Download one remote file to an exact absolute local path via SCP (jump chains supported). Refuses local symlink or directory targets; overwrites existing regular local files. Returns host, paths, size and duration; never returns credentials. Only exact approved (host_id, remote_path, local_path) tuples are allowed.";
            tool["inputSchema"] = schema;
            tools.push_back(tool);
        }
        if (commands_contain_tool(commands, "list_kube_configs")) {
            json schema = json::object();
            schema["type"] = "object";
            schema["properties"] = json::object();
            schema["additionalProperties"] = false;
            json tool = json::object();
            tool["name"] = "list_kube_configs";
            tool["description"] = "List vault kubeconfig summaries (id, name, filename, current context, cluster/context/user counts). Never returns kubeconfig content/credentials. Requires approved list_kube_configs.";
            tool["inputSchema"] = schema;
            tools.push_back(tool);
        }
        if (commands_contain_tool(commands, "kubectl")) {
            json props = json::object();
            json v;
            v = json::object(); v["type"] = "integer"; v["description"] = "Kubeconfig id (list_kube_configs)"; props["config_id"] = v;
            v = json::object(); v["type"] = "string"; v["description"] = "Kubeconfig id/name/filename (or config_id)"; props["config"] = v;
            v = json::object();
            v["type"] = "array";
            json items = json::object(); items["type"] = "string";
            v["items"] = items;
            v["minItems"] = 1;
            v["maxItems"] = 64;
            v["description"] = "Exact approved kubectl args array (e.g. [\"get\",\"pods\",\"-A\"], [\"logs\",\"-n\",\"prod\",\"--tail=200\",\"web-0\"])";
            props["args"] = v;
            v = json::object(); v["type"] = "number"; v["minimum"] = 1; v["maximum"] = 300; v["default"] = 30; props["timeout_seconds"] = v;
            json schema = json::object();
            schema["type"] = "object";
            schema["properties"] = props;
            schema["required"] = json::array({"args"});
            schema["additionalProperties"] = false;
            json tool = json::object();
            tool["name"] = "kubectl";
            tool["description"] = "Run local kubectl with a vault kubeconfig (pods, logs, events, scale, rollout restart, pod delete, non-interactive exec, etc.). Returns stdout, stderr, exit_code, duration. Temp kubeconfig is internal only and deleted immediately; credentials never returned. Credential/target overrides and `kubectl config view` are forbidden. Only exact approved (config, args) tuples are allowed.";
            tool["inputSchema"] = schema;
            tools.push_back(tool);
        }
        if (commands_contain_tool(commands, "port_forward")) {
            json props = json::object();
            json v;
            v = json::object(); v["type"] = "integer"; v["description"] = "SSH host id for forward/jump (list_hosts)"; props["via_host_id"] = v;
            v = json::object(); v["type"] = "integer"; v["minimum"] = 1; v["maximum"] = 65535; v["description"] = "Local port (127.0.0.1 only)"; props["local_port"] = v;
            v = json::object(); v["type"] = "string"; v["description"] = "Target host as seen from via_host"; props["remote_host"] = v;
            v = json::object(); v["type"] = "integer"; v["minimum"] = 1; v["maximum"] = 65535; v["description"] = "Target port"; props["remote_port"] = v;
            v = json::object(); v["type"] = "string"; v["description"] = "Optional name (auto-generated)"; props["name"] = v;
            json schema = json::object();
            schema["type"] = "object";
            schema["properties"] = props;
            schema["required"] = json::array({"via_host_id", "local_port", "remote_host", "remote_port"});
            schema["additionalProperties"] = false;
            json tool = json::object();
            tool["name"] = "port_forward";
            tool["description"] = "Create a persistent local SSH forward 127.0.0.1:<local_port> via via_host_id (jump chains supported) to remote_host:remote_port. Persisted in vault; auto-restarted after network errors, disconnects, or app restarts. Never returns credentials. Only exact approved (via_host_id, local_port, remote_host, remote_port, name) tuples are allowed. Creator fingerprint is stored; only the creator can delete via port_forward_delete.";
            tool["inputSchema"] = schema;
            tools.push_back(tool);
        }
        if (commands_contain_tool(commands, "port_forward_delete")) {
            json props = json::object();
            json v = json::object();
            v["type"] = "integer";
            v["description"] = "Port forward id (forward.id from port_forward)";
            props["id"] = v;
            json schema = json::object();
            schema["type"] = "object";
            schema["properties"] = props;
            schema["required"] = json::array({"id"});
            schema["additionalProperties"] = false;
            json tool = json::object();
            tool["name"] = "port_forward_delete";
            tool["description"] = "Delete an MCP-created persistent local forward and stop its tunnel immediately. Only the same requester fingerprint that created it (creator in this grant) can delete it; other clients/unowned mappings are rejected. Only the exact approved mapping id + snapshot is allowed.";
            tool["inputSchema"] = schema;
            tools.push_back(tool);
        }
        if (commands_contain_tool(commands, "get_password")) {
            json props = json::object();
            json v = json::object();
            v["type"] = "integer";
            v["description"] = "Entry id (preferred; or name)";
            props["id"] = v;
            v = json::object();
            v["type"] = "string";
            v["description"] = "Unique entry name (or id)";
            props["name"] = v;
            v = json::object();
            v["type"] = "string";
            v["description"] = "Optional account filter for duplicate names";
            props["account"] = v;
            json schema = json::object();
            schema["type"] = "object";
            schema["properties"] = props;
            schema["additionalProperties"] = false;
            json tool = json::object();
            tool["name"] = "get_password";
            tool["description"] = "Get a password-vault entry plaintext password. Highly sensitive: per-entry policy (default deny; approve = manual only, never auto-approved; allow = direct). Requester identity is not stored; the approved command is consumed after one successful read. Never save or forward the password. Only exact approved entries are allowed.";
            tool["inputSchema"] = schema;
            tools.push_back(tool);
        }
        return tools;
    }

    json dispatch_tool(const Grant& grant, const std::string& name, const json& args, bool& tool_error, std::string& error_code) {
        tool_error = false;
        error_code.clear();
        if (name == "list_hosts") {
            if (!has_scope(grant.scopes, "ssh")) throw Error("forbidden_scope", "当前授权不包含 SSH 主机操作权限", 403);
            return tool_list_hosts(args);
        }
        if (name == "ssh_exec") {
            if (!has_scope(grant.scopes, "ssh")) throw Error("forbidden_scope", "当前授权不包含 SSH 主机操作权限", 403);
            return tool_ssh_exec(args, grant.client_name);
        }
        if (name == "scp_upload") {
            if (!has_scope(grant.scopes, "ssh")) throw Error("forbidden_scope", "当前授权不包含 SSH 主机操作权限", 403);
            return tool_scp_upload(args, grant.client_name);
        }
        if (name == "scp_download") {
            if (!has_scope(grant.scopes, "ssh")) throw Error("forbidden_scope", "当前授权不包含 SSH 主机操作权限", 403);
            return tool_scp_download(args, grant.client_name);
        }
        if (name == "list_kube_configs") {
            if (!has_scope(grant.scopes, "kubernetes")) throw Error("forbidden_scope", "当前授权不包含 Kubernetes 命令权限", 403);
            return tool_list_kube_configs(args);
        }
        if (name == "kubectl") {
            if (!has_scope(grant.scopes, "kubernetes")) throw Error("forbidden_scope", "当前授权不包含 Kubernetes 命令权限", 403);
            return tool_kubectl(args, grant.client_name);
        }
        if (name == "port_forward") {
            if (!has_scope(grant.scopes, "ssh")) throw Error("forbidden_scope", "当前授权不包含 SSH 主机操作权限", 403);
            return tool_port_forward(args, grant.client_name, grant.fingerprint_hash);
        }
        if (name == "port_forward_delete") {
            if (!has_scope(grant.scopes, "ssh")) throw Error("forbidden_scope", "当前授权不包含 SSH 主机操作权限", 403);
            return tool_port_forward_delete(args, grant.client_name, grant.fingerprint_hash);
        }
        if (name == "get_password") {
            if (!has_scope(grant.scopes, "password")) throw Error("forbidden_scope", "当前授权不包含密码箱获取权限", 403);
            return tool_get_password(args);
        }
        throw Error("unknown_tool", "未知工具: " + name, 404);
    }
};

McpManager::McpManager(Service& service, sshclient::SshClientManager& ssh) : impl_(std::make_unique<Impl>(service, ssh)) {}

McpManager::~McpManager() {
    if (impl_) shutdown();
}

void McpManager::set_port(int port) {
    impl_->port.store(port);
}

std::string McpManager::endpoint_url() const {
    return impl_->endpoint_url();
}

json McpManager::create_auth_request(const json& params) {
    return impl_->create_request_json(params);
}

json McpManager::poll_auth_request(const std::string& request_id, const std::string& poll_secret) {
    return impl_->poll_request_json(request_id, poll_secret);
}

json McpManager::list_pending_requests() {
    Impl& impl = *impl_;
    impl.require_ui_unlocked();
    std::lock_guard<std::mutex> lk(impl.mu);
    impl.prune_locked();
    std::vector<std::shared_ptr<Impl::PendingRequest>> pending;
    for (const auto& kv : impl.requests) {
        if (kv.second->status == "pending") pending.push_back(kv.second);
    }
    // Oldest request first so the popup queue is deterministic (FIFO) even within the same second.
    std::sort(pending.begin(), pending.end(), [](const auto& a, const auto& b) { return a->seq < b->seq; });
    json arr = json::array();
    for (const auto& r : pending) arr.push_back(impl.pending_json(*r));
    return {{"requests", arr}};
}

json McpManager::approve_request(const std::string& id, const json& params) {
    Impl& impl = *impl_;
    impl.require_ui_unlocked();
    impl.ensure_persisted_loaded();
    int64_t auto_window = 0;
    bool auto_allow_low_risk = true;
    bool auto_allow_high_risk = false;
    if (params.is_object() && params.contains("auto_approve_allow_low_risk") &&
        !params["auto_approve_allow_low_risk"].is_null()) {
        if (!params["auto_approve_allow_low_risk"].is_boolean()) {
            throw Error("invalid_input", "auto_approve_allow_low_risk 必须为布尔值", 400);
        }
        auto_allow_low_risk = params["auto_approve_allow_low_risk"].get<bool>();
    }
    if (params.is_object() && params.contains("auto_approve_allow_high_risk") &&
        !params["auto_approve_allow_high_risk"].is_null()) {
        if (!params["auto_approve_allow_high_risk"].is_boolean()) {
            throw Error("invalid_input", "auto_approve_allow_high_risk 必须为布尔值", 400);
        }
        auto_allow_high_risk = params["auto_approve_allow_high_risk"].get<bool>();
    }
    if (params.is_object() && params.contains("auto_approve") && !params["auto_approve"].is_null()) {
        if (!params["auto_approve"].is_boolean()) throw Error("invalid_input", "auto_approve 必须为布尔值", 400);
        if (params["auto_approve"].get<bool>()) {
            if (!params.contains("auto_approve_seconds") || !params["auto_approve_seconds"].is_number_integer()) {
                throw Error("invalid_input", "启用请求者指纹自动授权需要提供整数 auto_approve_seconds（60–86400 秒）", 400);
            }
            auto_window = params["auto_approve_seconds"].get<int64_t>();
            if (auto_window < kMinAutoApproveSeconds || auto_window > kMaxAutoApproveSeconds) {
                throw Error("invalid_input", "请求者指纹自动授权有效期需在 60 秒到 24 小时之间", 400);
            }
        }
    }
    std::shared_ptr<Impl::PendingRequest> req;
    std::shared_ptr<Impl::Grant> grant;
    std::shared_ptr<Impl::AutoRule> auto_rule;
    std::vector<Impl::QueuedAutoApproval> queued_auto;
    int64_t ttl = 0;
    std::string policy_deny_reason;
    bool password_sensitive = false;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        impl.require_ui_unlocked();
        impl.prune_locked();
        auto it = impl.requests.find(id);
        if (it == impl.requests.end()) throw Error("not_found", "授权请求不存在或已过期", 404);
        req = it->second;
        if (req->status != "pending") {
            throw Error("invalid_state", req->status == "expired" ? "授权请求已过期" : "授权请求已处理", 409);
        }
        password_sensitive = commands_require_manual_approval(req->commands);
        if (auto_window > 0 && password_sensitive) {
            throw Error("invalid_input", "密码箱获取请求必须人工审批，不能开启自动授权", 400);
        }
        ttl = req->duration_seconds;
        if (params.is_object() && params.contains("ttl_seconds") && !params["ttl_seconds"].is_null()) {
            if (!params["ttl_seconds"].is_number_integer()) throw Error("invalid_input", "ttl_seconds 必须为整数", 400);
            ttl = params["ttl_seconds"].get<int64_t>();
        }
        if (ttl < kMinTtlSeconds || ttl > kMaxTtlSeconds) {
            throw Error("invalid_input", "授权有效期需在 60 秒到 7 天之间", 400);
        }
        const Impl::PolicyDecision policy = impl.evaluate_security_policy(req->commands, req->ai_review);
        if (policy.outcome == Impl::PolicyDecision::Outcome::Deny) {
            req->status = "denied";
            req->decided_at = now_s();
            policy_deny_reason = policy.denied_message;
            if (password_sensitive) {
                crypto::secure_zero(req->fingerprint_hash);
                crypto::secure_zero(req->auto_approval_key_hash);
                req->client_name = "密码箱请求";
                req->client_version.clear();
            }
            impl.record_password_access_events(req->commands, "policy_denied");
            impl.notify_pending_count_locked();
        } else {
            if (auto_window > 0 && req->auto_approval_key_hash.empty()) {
                throw Error("invalid_input", "开启自动授权要求该请求提供高熵 auto_approval_key（32–256 个可见 ASCII 字符，仅保存摘要）", 400);
            }
            grant = impl.issue_grant_locked(req, ttl, false);
            if (password_sensitive) {
                impl.record_password_access_events(req->commands, "approved");
            }
            if (auto_window > 0) {
                auto_rule = impl.upsert_auto_rule_locked(*req, auto_window, auto_allow_low_risk, auto_allow_high_risk);
                queued_auto = impl.approve_pending_requests_for_rule_locked(*auto_rule);
            }
            impl.notify_pending_count_locked();
        }
    }
    impl.cv.notify_all();
    if (!policy_deny_reason.empty()) {
        impl.audit_policy_deny(req->client_name, req->commands, policy_deny_reason);
        throw Error("policy_denied", policy_deny_reason, 403);
    }
    const size_t cmd_count = req->commands.is_array() ? req->commands.size() : 0;
    try {
        const std::string subject = password_sensitive ? "密码箱请求" : req->client_name;
        const std::string detail = password_sensitive
                                       ? ("人工批准 MCP 密码箱获取请求，允许执行 " + std::to_string(cmd_count) +
                                          " 条命令（范围：" + scopes_text(req->scopes) + "，请求时长 " +
                                          std::to_string(req->duration_seconds) + " 秒，批准有效期 " +
                                          std::to_string(ttl) + " 秒；请求者身份不落盘、不记录）")
                                       : ("授权 MCP 客户端「" + req->client_name + "」执行 " + std::to_string(cmd_count) +
                                          " 条命令（范围：" + scopes_text(req->scopes) + "，请求时长 " +
                                          std::to_string(req->duration_seconds) + " 秒，批准有效期 " + std::to_string(ttl) + " 秒）");
        impl.service.record_audit("mcp.authorize", "mcp", std::nullopt, subject, detail);
    } catch (...) {
    }
    if (auto_rule && auto_window > 0) {
        const std::string source = auto_rule->client_name + (auto_rule->client_version.empty() ? "" : " v" + auto_rule->client_version);
        try {
            impl.service.record_audit("mcp.auto_rule", "mcp", std::nullopt, auto_rule->client_name,
                                      "为 MCP 请求者指纹与客户端证明密钥开启自动授权规则（客户端「" + source + "」，" +
                                          std::to_string(auto_window) + " 秒内按风险等级自动批准携带同一指纹与证明密钥、同一设备的后续授权申请（无风险只读=始终自动批准，低风险=" +
                                          (auto_rule->allow_low_risk ? "允许" : "拒绝") + "，高风险=" +
                                          (auto_rule->allow_high_risk ? "允许" : "拒绝") + "，设备范围 " +
                                          std::to_string(auto_rule->device_scope.size()) + " 项，不跨设备），最长 24 小时；仅保存不可逆指纹与证明密钥摘要用于跨重启复用，原始值不落盘、不公开）");
        } catch (...) {
        }
        for (const auto& qa : queued_auto) {
            impl.audit_auto_approve(*qa.req, *qa.grant, *auto_rule, qa.risk_level);
        }
    }
    json out;
    out["grant"] = impl.grant_json(*grant);
    out["request"] = impl.pending_json(*req);
    out["auto_rule"] = auto_rule ? impl.auto_rule_json(*auto_rule) : json(nullptr);
    out["auto_approved_queued"] = queued_auto.size();
    return out;
}

json McpManager::deny_request(const std::string& id) {
    Impl& impl = *impl_;
    impl.require_ui_unlocked();
    std::shared_ptr<Impl::PendingRequest> req;
    bool password_sensitive = false;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        impl.require_ui_unlocked();
        impl.prune_locked();
        auto it = impl.requests.find(id);
        if (it == impl.requests.end()) throw Error("not_found", "授权请求不存在或已过期", 404);
        req = it->second;
        if (req->status != "pending") {
            throw Error("invalid_state", req->status == "expired" ? "授权请求已过期" : "授权请求已处理", 409);
        }
        password_sensitive = commands_require_manual_approval(req->commands);
        req->status = "denied";
        req->decided_at = now_s();
        if (password_sensitive) {
            crypto::secure_zero(req->fingerprint_hash);
            crypto::secure_zero(req->auto_approval_key_hash);
            req->client_name = "密码箱请求";
            req->client_version.clear();
            impl.record_password_access_events(req->commands, "denied");
        }
        impl.notify_pending_count_locked();
    }
    impl.cv.notify_all();
    try {
        const std::string subject = password_sensitive ? "密码箱请求" : req->client_name;
        const std::string detail = password_sensitive
                                       ? "拒绝 MCP 密码箱获取请求（请求者身份不落盘、不记录）"
                                       : "拒绝 MCP 客户端「" + req->client_name + "」的访问请求";
        impl.service.record_audit("mcp.deny", "mcp", std::nullopt, subject, detail);
    } catch (...) {
    }
    return {{"denied", true}, {"request", impl.pending_json(*req)}};
}

json McpManager::list_grants() {
    Impl& impl = *impl_;
    impl.require_ui_unlocked();
    impl.ensure_persisted_loaded();
    std::lock_guard<std::mutex> lk(impl.mu);
    impl.prune_locked();
    json arr = json::array();
    for (const auto& kv : impl.grants) arr.push_back(impl.grant_json(*kv.second));
    return {{"grants", arr}, {"now", now_s()}};
}

json McpManager::extend_grant(const std::string& id, const json& params) {
    Impl& impl = *impl_;
    impl.require_ui_unlocked();
    impl.ensure_persisted_loaded();
    if (!params.is_object() || !params.contains("extend_seconds") || !params["extend_seconds"].is_number_integer()) {
        throw Error("invalid_input", "延长 MCP 授权需要整数 extend_seconds（60–604800 秒）", 400);
    }
    const int64_t extend_seconds = params["extend_seconds"].get<int64_t>();
    if (extend_seconds < kMinTtlSeconds || extend_seconds > kMaxTtlSeconds) {
        throw Error("invalid_input", "延长时长需在 60 秒到 7 天之间", 400);
    }
    std::shared_ptr<Impl::Grant> grant;
    int64_t old_expires = 0;
    int64_t new_expires = 0;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        impl.prune_locked();
        auto it = impl.grants.find(id);
        if (it == impl.grants.end()) throw Error("not_found", "MCP 授权不存在或已过期", 404);
        grant = it->second;
        if (commands_require_manual_approval(grant->commands)) {
            throw Error("invalid_input", "密码箱获取授权不支持延长，请重新发起人工审批", 400);
        }
        const int64_t now = now_s();
        old_expires = grant->expires_at;
        const int64_t base = std::max(old_expires, now);
        if (extend_seconds > (now + kMaxTtlSeconds) - base) {
            throw Error("invalid_input", "延长后授权剩余有效期不能超过 7 天", 400);
        }
        new_expires = base + extend_seconds;
        grant->expires_at = new_expires;
        grant->duration_seconds = std::max(grant->duration_seconds, new_expires - now);
        try {
            impl.persist_grant_locked(*grant);
        } catch (...) {
        }
    }
    try {
        impl.service.record_audit("mcp.extend", "mcp", std::nullopt, grant->client_name,
                                  "延长 MCP 客户端「" + grant->client_name + "」授权时效 +" +
                                      std::to_string(extend_seconds) + " 秒（原到期 " + std::to_string(old_expires) +
                                      "，新到期 " + std::to_string(new_expires) + "，剩余 " +
                                      std::to_string(std::max<int64_t>(0, new_expires - now_s())) + " 秒）");
    } catch (...) {
    }
    json out;
    out["extended"] = true;
    out["extend_seconds"] = extend_seconds;
    out["grant"] = impl.grant_json(*grant);
    out["now"] = now_s();
    return out;
}

json McpManager::revoke_grant(const std::string& id) {
    Impl& impl = *impl_;
    impl.require_ui_unlocked();
    impl.ensure_persisted_loaded();
    std::shared_ptr<Impl::Grant> grant;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        impl.prune_locked();
        auto it = impl.grants.find(id);
        if (it == impl.grants.end()) throw Error("not_found", "MCP 授权不存在或已过期", 404);
        grant = it->second;
        impl.grants.erase(it);
    }
    try {
        impl.service.mcp_delete_grant_row(id);
    } catch (...) {
    }
    try {
        impl.service.record_audit("mcp.revoke", "mcp", std::nullopt, grant->client_name,
                                  "撤销 MCP 客户端「" + grant->client_name + "」的访问授权");
    } catch (...) {
    }
    Impl::wipe_grant(*grant);
    return {{"revoked", true}, {"grant_id", id}};
}

json McpManager::list_auto_rules() {
    Impl& impl = *impl_;
    impl.require_ui_unlocked();
    impl.ensure_persisted_loaded();
    std::lock_guard<std::mutex> lk(impl.mu);
    impl.prune_locked();
    std::vector<std::shared_ptr<Impl::AutoRule>> rules;
    for (auto& kv : impl.auto_rules) rules.push_back(kv.second);
    std::sort(rules.begin(), rules.end(), [](const auto& a, const auto& b) { return a->expires_at < b->expires_at; });
    json arr = json::array();
    for (auto& r : rules) arr.push_back(impl.auto_rule_json(*r));
    return {{"rules", arr}, {"now", now_s()}};
}

json McpManager::extend_auto_rule(const std::string& id, const json& params) {
    Impl& impl = *impl_;
    impl.require_ui_unlocked();
    impl.ensure_persisted_loaded();
    if (!params.is_object() || !params.contains("extend_seconds") || !params["extend_seconds"].is_number_integer()) {
        throw Error("invalid_input", "延长自动授权需要整数 extend_seconds（60–86400 秒）", 400);
    }
    const int64_t extend_seconds = params["extend_seconds"].get<int64_t>();
    if (extend_seconds < kMinAutoApproveSeconds || extend_seconds > kMaxAutoApproveSeconds) {
        throw Error("invalid_input", "延长时长需在 60 秒到 24 小时之间", 400);
    }
    std::shared_ptr<Impl::AutoRule> rule;
    int64_t old_expires = 0;
    int64_t new_expires = 0;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        impl.prune_locked();
        auto it = impl.auto_rules.find(id);
        if (it == impl.auto_rules.end()) throw Error("not_found", "自动授权规则不存在或已过期", 404);
        rule = it->second;
        const int64_t now = now_s();
        old_expires = rule->expires_at;
        const int64_t base = std::max(old_expires, now);
        if (extend_seconds > (now + kMaxAutoApproveSeconds) - base) {
            throw Error("invalid_input", "延长后自动授权剩余有效期不能超过 24 小时", 400);
        }
        new_expires = base + extend_seconds;
        rule->expires_at = new_expires;
        try {
            impl.persist_auto_rule_locked(*rule);
        } catch (...) {
        }
    }
    try {
        const std::string source = rule->client_name + (rule->client_version.empty() ? "" : " v" + rule->client_version);
        impl.service.record_audit("mcp.auto_rule_extend", "mcp", std::nullopt, rule->client_name,
                                  "延长 MCP 请求者指纹自动授权规则时效 +" + std::to_string(extend_seconds) +
                                      " 秒（客户端「" + source + "」，原到期 " + std::to_string(old_expires) +
                                      "，新到期 " + std::to_string(new_expires) + "，剩余 " +
                                      std::to_string(std::max<int64_t>(0, new_expires - now_s())) +
                                      " 秒；仅保存不可逆指纹摘要，原始指纹不落盘、不公开）");
    } catch (...) {
    }
    json out;
    out["extended"] = true;
    out["extend_seconds"] = extend_seconds;
    out["rule"] = impl.auto_rule_json(*rule);
    out["now"] = now_s();
    return out;
}

json McpManager::revoke_auto_rule(const std::string& id) {
    Impl& impl = *impl_;
    impl.require_ui_unlocked();
    impl.ensure_persisted_loaded();
    std::shared_ptr<Impl::AutoRule> rule;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        impl.prune_locked();
        auto it = impl.auto_rules.find(id);
        if (it == impl.auto_rules.end()) throw Error("not_found", "自动授权规则不存在或已过期", 404);
        rule = it->second;
        impl.auto_rules.erase(it);
    }
    try {
        impl.service.mcp_delete_auto_rule_row(id);
    } catch (...) {
    }
    try {
        const std::string source = rule->client_name + (rule->client_version.empty() ? "" : " v" + rule->client_version);
        impl.service.record_audit("mcp.auto_rule_revoke", "mcp", std::nullopt, rule->client_name,
                                  "撤销 MCP 请求者指纹自动授权规则（客户端「" + source + "」，后续申请需重新弹窗确认；仅保存不可逆指纹摘要用于跨重启复用，原始指纹不落盘、不公开）");
    } catch (...) {
    }
    Impl::wipe_rule(*rule);
    return {{"revoked", true}, {"rule_id", id}};
}

json McpManager::info() {
    Impl& impl = *impl_;
    impl.require_ui_unlocked();
    impl.ensure_persisted_loaded();
    std::lock_guard<std::mutex> lk(impl.mu);
    impl.prune_locked();
    int pending = 0;
    for (const auto& kv : impl.requests) {
        if (kv.second->status == "pending") ++pending;
    }
    const std::string base = impl.base_url();
    json out;
    out["port"] = impl.port.load();
    out["protocol"] = "streamable-http";
    out["endpoint"] = impl.endpoint_url();
    out["auth_request_url"] = base.empty() ? "" : base + "/mcp/auth/request";
    out["auth_status_url"] = base.empty() ? "" : base + "/mcp/auth/status";
    out["pending_requests"] = pending;
    out["active_grants"] = impl.grants.size();
    out["scopes"] = json::array({{{"id", "ssh"}, {"label", "SSH 主机操作"}},
                                 {{"id", "kubernetes"}, {"label", "Kubernetes 命令"}},
                                 {{"id", "password"}, {"label", "密码箱获取"}}});
    return out;
}

std::size_t McpManager::pending_count() {
    Impl& impl = *impl_;
    std::lock_guard<std::mutex> lk(impl.mu);
    impl.prune_locked();
    std::size_t count = 0;
    for (const auto& kv : impl.requests) {
        if (kv.second && kv.second->status == "pending") ++count;
    }
    return count;
}

McpManager::RpcResponse McpManager::handle_rpc(const std::string& bearer_token, const json& body) {
    Impl& impl = *impl_;
    impl.ensure_persisted_loaded();
    RpcResponse res;
    res.http_status = 200;
    res.headers.emplace_back("Cache-Control", "no-store");
    if (!body.is_object()) {
        res.http_status = 400;
        res.body = rpc_error(nullptr, -32600, "Invalid Request: expected a JSON object");
        return res;
    }
    const bool has_id = body.contains("id") && !body["id"].is_null();
    const json id = has_id ? body["id"] : json(nullptr);
    if (!body.contains("method") || !body["method"].is_string()) {
        res.http_status = 400;
        res.body = rpc_error(id, -32600, "Invalid Request: missing method");
        return res;
    }
    const std::string method = body["method"].get<std::string>();
    json params = body.contains("params") ? body["params"] : json::object();
    if (params.is_null()) params = json::object();

    if (!has_id) {
        // JSON-RPC notification (e.g. notifications/initialized): acknowledge without a body.
        res.http_status = 202;
        res.has_body = false;
        return res;
    }

    if (method == "initialize") {
        std::shared_ptr<Impl::Grant> grant;
        if (!bearer_token.empty()) {
            std::lock_guard<std::mutex> lk(impl.mu);
            grant = impl.authenticate_locked(bearer_token);
            if (!grant) {
                res.http_status = 401;
                res.headers.emplace_back("WWW-Authenticate", "Bearer realm=\"keybox-mcp\"");
                res.body = rpc_error(id, -32002, "MCP 访问令牌无效、已过期或已被撤销；如需重新授权请先不带令牌调用 initialize，或通过 /mcp/auth/request 发起授权请求");
                return res;
            }
        }
        if (!grant) {
            // Do not reveal vault lock state. A UI-only lock keeps the vault unlocked, so initialize
            // proceeds through the normal pending/approval flow.
            if (!impl.vault_unlocked()) {
                res.http_status = 403;
                res.body = rpc_error(id, -32003, "用户拒绝了 MCP 访问授权");
                return res;
            }
            // No token supplied: the initialize request must carry an explicit command list,
            // requested authorization duration and requester fingerprint.
            json auth_src = params;
            if (params.is_object() && params.contains("authorization") && params["authorization"].is_object()) {
                auth_src = params["authorization"];
            }
            if (!auth_src.is_object() || !auth_src.contains("commands") || !auth_src.contains("duration_seconds")) {
                res.http_status = 400;
                res.body = rpc_error(id, -32602,
                                     "initialize 授权请求必须携带明确的命令列表 commands、授权时长 duration_seconds（60–604800 秒）与请求者指纹 fingerprint（8–256 个可见 ASCII 字符）；"
                                     "可在 params 中传入 {\"commands\":[{\"tool\":\"list_hosts\"}],\"duration_seconds\":600,\"fingerprint\":\"your-agent-fingerprint\"}，"
                                     "或先调用 POST /mcp/auth/request 再携带 bearer token 调用 initialize");
                return res;
            }
            json req_commands;
            std::vector<std::string> req_scopes;
            int64_t req_duration = 0;
            std::string req_message = "MCP initialize";
            std::string req_fingerprint_hash;
            std::string req_auto_key_hash;
            try {
                if (auth_src.contains("message") && !auth_src["message"].is_null()) {
                    if (!auth_src["message"].is_string()) throw Error("invalid_input", "message 必须为字符串", 400);
                    req_message = trim_copy(auth_src["message"].get<std::string>());
                    if (req_message.empty()) req_message = "MCP initialize";
                    if (req_message.size() > 500) throw Error("invalid_input", "message 过长（最多 500 个字符）", 400);
                }
                req_fingerprint_hash = impl.fingerprint_hash_arg(auth_src, "initialize 授权请求");
                req_auto_key_hash = impl.auto_approval_key_hash_arg(auth_src, "initialize 授权请求");
                auto normalized = impl.normalize_commands(auth_src["commands"]);
                req_commands = normalized.first;
                req_scopes = normalized.second;
                req_duration = impl.parse_duration_seconds(auth_src, "initialize 授权请求");
            } catch (const Error& e) {
                res.http_status = e.http_status >= 400 && e.http_status < 500 ? e.http_status : 400;
                res.body = rpc_error(id, -32602, e.what());
                return res;
            }
            json ci = (params.is_object() && params.contains("clientInfo") && params["clientInfo"].is_object()) ? params["clientInfo"] : json::object();
            std::string cname = trim_copy(ci.value("name", "MCP Agent"));
            if (cname.empty()) cname = "MCP Agent";
            if (cname.size() > 80) cname.resize(80);
            std::string cver = trim_copy(ci.value("version", ""));
            if (cver.size() > 40) cver.resize(40);
            const json agent_commands = impl.agent_visible_commands(req_commands);
            const json ai_review = impl.ai_review_commands(agent_commands, req_duration, cname);
            const Impl::PolicyDecision policy = impl.evaluate_security_policy(req_commands, ai_review);
            if (policy.outcome == Impl::PolicyDecision::Outcome::Deny) {
                impl.record_password_access_events(req_commands, "policy_denied");
                impl.audit_policy_deny(cname, req_commands, policy.denied_message);
                res.http_status = 403;
                res.body = rpc_error(id, -32003, policy.denied_message);
                return res;
            }
            std::shared_ptr<Impl::PendingRequest> req;
            std::shared_ptr<Impl::AutoRule> matched_rule;
            Impl::AutoFilterDecision auto_decision;
            bool auto_approved = false;
            bool auto_approved_by_policy = false;
            {
                std::lock_guard<std::mutex> lk(impl.mu);
                impl.prune_locked();
                matched_rule = impl.find_auto_rule_locked(req_fingerprint_hash);
                if (policy.outcome == Impl::PolicyDecision::Outcome::Allow) {
                    if (impl.pending_request_count_locked() >= 8) {
                        res.http_status = 429;
                        res.body = rpc_error(id, -32000, "Too many pending MCP authorization requests");
                        return res;
                    }
                    req = impl.make_request(cname, cver, req_fingerprint_hash, req_auto_key_hash, req_commands, req_scopes,
                                            req_duration, req_message);
                    req->ai_review = ai_review;
                    grant = impl.issue_grant_locked(req, std::min<int64_t>(req_duration, kMaxAutoApproveSeconds), true);
                    auto_approved = true;
                    auto_approved_by_policy = true;
                } else {
                    if (matched_rule) {
                        auto_decision = impl.evaluate_auto_approval_locked(*matched_rule, req_commands, req_duration, ai_review,
                                                                           req_auto_key_hash);
                    }
                    if (matched_rule && auto_decision.allowed) {
                        req = impl.make_request(cname, cver, req_fingerprint_hash, req_auto_key_hash, req_commands, req_scopes,
                                                req_duration, req_message);
                        req->ai_review = ai_review;
                        grant = impl.issue_grant_locked(req, std::min<int64_t>(req_duration, kMaxAutoApproveSeconds), true);
                        auto_approved = true;
                    } else {
                        if (impl.pending_request_count_locked() >= 8) {
                            res.http_status = 429;
                            res.body = rpc_error(id, -32000, "Too many pending MCP authorization requests");
                            return res;
                        }
                        req = impl.make_request(cname, cver, req_fingerprint_hash, req_auto_key_hash, req_commands, req_scopes,
                                                req_duration, req_message);
                        req->ai_review = ai_review;
                    }
                }
                impl.notify_pending_count_locked();
            }
            if (auto_approved_by_policy) {
                if (commands_require_manual_approval(req->commands)) {
                    impl.record_password_access_events(req->commands, "requested");
                    impl.record_password_access_events(req->commands, "approved");
                }
                impl.audit_policy_allow(*req, *grant, policy.risk_level);
            } else if (auto_approved) {
                impl.audit_auto_approve(*req, *grant, *matched_rule, auto_decision.risk_level);
            } else {
                if (commands_require_manual_approval(req->commands)) {
                    impl.record_password_access_events(req->commands, "requested");
                    try {
                        impl.service.record_audit("password.mcp_request", "mcp", std::nullopt, "密码箱请求",
                                                  "MCP 请求获取密码箱条目「" + impl.password_command_names(req->commands) +
                                                      "」的明文密码（等待人工确认；请求者身份不落盘、不记录）");
                    } catch (...) {
                    }
                }
                app_attention::request();
                std::string fail_status;
                grant = impl.wait_for_grant(req, fail_status);
                if (!grant) {
                    if (fail_status == "denied") {
                        res.http_status = 403;
                        res.body = rpc_error(id, -32003, "用户拒绝了 MCP 访问授权");
                    } else {
                        res.http_status = 408;
                        res.body = rpc_error(id, -32001, "等待用户授权超时，请重试并确认 Keybox 窗口中的授权弹窗");
                    }
                    return res;
                }
            }
        }
        std::string requested_version = "2025-03-26";
        if (params.is_object() && params.contains("protocolVersion") && params["protocolVersion"].is_string()) {
            requested_version = params["protocolVersion"].get<std::string>();
        }
        std::string negotiated = "2025-03-26";
        if (requested_version == "2024-11-05" || requested_version == "2025-03-26" || requested_version == "2025-06-18") {
            negotiated = requested_version;
        }
        json result;
        result["protocolVersion"] = negotiated;
        result["capabilities"] = {{"tools", json::object()}};
        result["serverInfo"] = {{"name", "keybox"}, {"version", "1.0.0"}};
        result["instructions"] =
            "Keybox MCP: user-approved SSH/Kubernetes ops. "
            "Authorization requires commands, duration_seconds, fingerprint (8-256 visible ASCII chars). "
            "Auto-approval also requires a client-generated high-entropy auto_approval_key (32-256 visible ASCII chars; digest stored only) and reuses only exact manually approved commands; missing/unprovable keys need manual approval. "
            "Users review commands in a Keybox popup. Tokens allow exact listed commands only; unlisted commands are rejected. "
            "ssh_exec sudo:true runs via non-interactive sudo (password internal, never returned) and must be approved with sudo:true. "
            "scp_upload/scp_download transfer one regular file via managed SSH with exact absolute paths (local symlinks rejected); only exact approved tuples are allowed. "
            "port_forward creates persistent 127.0.0.1 forwards (auto-restored; exact tuple must be approved); port_forward_delete requires the creator fingerprint. "
            "get_password follows per-entry policy (default deny; approve = manual only, never auto-approved; allow = direct); requester identity is not stored and the command is consumed after one successful read; never save or forward passwords. "
            "SSH keys, passphrases, host passwords, and kubeconfig contents are never returned.";
        res.body = rpc_result(id, result);
        res.headers.emplace_back("Mcp-Session-Id", grant->token);
        res.headers.emplace_back("X-Keybox-Mcp-Token", grant->token);
        res.headers.emplace_back("X-Keybox-Mcp-Token-Expires", std::to_string(grant->expires_at));
        res.headers.emplace_back("MCP-Protocol-Version", negotiated);
        return res;
    }

    std::shared_ptr<Impl::Grant> grant;
    if (!bearer_token.empty()) {
        std::lock_guard<std::mutex> lk(impl.mu);
        grant = impl.authenticate_locked(bearer_token);
    }
    if (!grant) {
        res.http_status = 401;
        res.headers.emplace_back("WWW-Authenticate", "Bearer realm=\"keybox-mcp\"");
        res.body = rpc_error(id, -32002, "未授权：缺少或无效的 MCP 访问令牌（请先通过 Keybox 授权弹窗或 /mcp/auth/request 获取 token）");
        return res;
    }

    if (method == "ping") {
        res.body = rpc_result(id, json::object());
        return res;
    }
    if (method == "tools/list") {
        res.body = rpc_result(id, json{{"tools", impl.tool_definitions(grant->commands)}});
        return res;
    }
    if (method == "tools/call") {
        if (!params.is_object() || !params.contains("name") || !params["name"].is_string()) {
            res.body = rpc_error(id, -32602, "Invalid params: missing tool name");
            return res;
        }
        const std::string tool_name = params["name"].get<std::string>();
        json args = params.contains("arguments") ? params["arguments"] : json::object();
        if (args.is_null()) args = json::object();
        if (!args.is_object()) {
            res.body = rpc_error(id, -32602, "Invalid params: arguments must be an object");
            return res;
        }
        const bool known_tool = tool_name == "list_hosts" || tool_name == "ssh_exec" || tool_name == "scp_upload" ||
                                tool_name == "scp_download" || tool_name == "list_kube_configs" ||
                                tool_name == "kubectl" || tool_name == "port_forward" ||
                                tool_name == "port_forward_delete" || tool_name == "get_password";
        if (!known_tool) {
            res.body = rpc_error(id, -32602, "Unknown tool: " + tool_name);
            return res;
        }
        if (!impl.commands_contain_tool(grant->commands, tool_name)) {
            res.body = rpc_error(id, -32002, "当前 MCP 授权的命令列表不包含工具 " + tool_name + "（请重新发起授权请求并在命令列表中明确列出）");
            return res;
        }
        // Enforce the approved command whitelist (exact host + command / config + args).
        json password_call_cmd = json::object();
        try {
            bool checkable = false;
            json call_cmd = json::object();
            if (tool_name == "list_hosts" || tool_name == "list_kube_configs") {
                call_cmd = json{{"tool", tool_name}};
                checkable = true;
            } else if (tool_name == "ssh_exec") {
                Impl::ParsedSshCall sc = impl.parse_ssh_call(args);
                call_cmd = impl.canonical_ssh_command(sc.host_id, sc.command, sc.use_sudo);
                checkable = true;
            } else if (tool_name == "scp_upload" || tool_name == "scp_download") {
                Impl::ParsedScpCall sc = impl.parse_scp_call(args);
                call_cmd = impl.canonical_scp_command(tool_name, sc.host_id, "", sc.local_path, sc.remote_path);
                checkable = true;
            } else if (tool_name == "kubectl") {
                Impl::ParsedKubectlCall kc = impl.parse_kubectl_call(args);
                json selected = impl.resolve_kube_config_selection(args);
                call_cmd = impl.canonical_kubectl_command(selected["id"].get<int64_t>(), kc.args);
                checkable = true;
            } else if (tool_name == "port_forward") {
                Impl::ParsedPortForwardCall pf = impl.parse_port_forward_call(args);
                json host = impl.service.get_host(pf.via_host_id);
                call_cmd = impl.canonical_port_forward_command(pf, host.value("name", ""));
                checkable = true;
            } else if (tool_name == "port_forward_delete") {
                Impl::ParsedPortForwardDeleteCall pfd = impl.parse_port_forward_delete_call(args);
                json forward = impl.service.get_port_forward(pfd.id);
                call_cmd = impl.canonical_port_forward_delete_command(forward);
                checkable = true;
            } else if (tool_name == "get_password") {
                Impl::ParsedPasswordCall pc = impl.parse_password_call(args);
                json entry = impl.resolve_password_entry_selection(pc);
                call_cmd = impl.canonical_password_command(entry);
                password_call_cmd = call_cmd;
                checkable = true;
            }
            if (checkable && !impl.command_allowed(grant->commands, call_cmd)) {
                res.body = rpc_error(id, -32004, "该命令未包含在已授权的命令列表中，未执行；请重新发起授权请求并在弹窗中确认明确的命令列表");
                return res;
            }
        } catch (const Error&) {
            // Malformed arguments or unresolvable kubeconfig fall through so the tool reports the detailed error.
        }
        try {
            bool tool_error = false;
            std::string err_code;
            json result = impl.dispatch_tool(*grant, tool_name, args, tool_error, err_code);
            std::string text = result.dump(2, ' ', false, json::error_handler_t::replace);
            json tool_result;
            tool_result["content"] = json::array({{{"type", "text"}, {"text", text}}});
            tool_result["isError"] = false;
            res.body = rpc_result(id, tool_result);
            if (tool_name == "get_password" && password_call_cmd.is_object() && !password_call_cmd.empty()) {
                impl.consume_grant_command_locked(grant->id, password_call_cmd);
            }
        } catch (const Error& e) {
            json content = json::array({{{"type", "text"}, {"text", "[" + e.code + "] " + std::string(e.what())}}});
            res.body = rpc_result(id, json{{"content", content}, {"isError", true}});
        } catch (const std::exception& e) {
            json content = json::array({{{"type", "text"}, {"text", std::string("internal error: ") + e.what()}}});
            res.body = rpc_result(id, json{{"content", content}, {"isError", true}});
        }
        return res;
    }
    res.body = rpc_error(id, -32601, "Method not found: " + method);
    return res;
}

void McpManager::revoke_all() {
    Impl& impl = *impl_;
    bool had_any = false;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        for (auto& kv : impl.requests) {
            if (kv.second->status == "pending") {
                kv.second->status = "denied";
                kv.second->decided_at = now_s();
                had_any = true;
            }
        }
        if (!impl.grants.empty()) had_any = true;
        if (!impl.auto_rules.empty()) had_any = true;
        for (auto& kv : impl.grants) Impl::wipe_grant(*kv.second);
        for (auto& kv : impl.auto_rules) Impl::wipe_rule(*kv.second);
        impl.grants.clear();
        impl.auto_rules.clear();
        impl.notify_pending_count_locked();
    }
    try {
        impl.service.mcp_clear_persisted();
    } catch (...) {
    }
    impl.persisted_loaded.store(true);
    impl.cv.notify_all();
    if (had_any) {
        try {
            impl.service.record_audit("mcp.revoke", "mcp", std::nullopt, "全部 MCP 授权",
                                      "锁定保险库或退出，撤销全部 MCP 授权并拒绝待处理请求");
        } catch (...) {
        }
    }
}

void McpManager::shutdown() {
    Impl& impl = *impl_;
    impl.stopping.store(true);
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        for (auto& kv : impl.requests) {
            if (kv.second->status == "pending") {
                kv.second->status = "denied";
                kv.second->decided_at = now_s();
            }
        }
        for (auto& kv : impl.grants) Impl::wipe_grant(*kv.second);
        for (auto& kv : impl.auto_rules) Impl::wipe_rule(*kv.second);
        impl.grants.clear();
        impl.auto_rules.clear();
    }
    impl.cv.notify_all();
}

} // namespace keybox
