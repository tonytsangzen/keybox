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
using namespace km::proc;

namespace km {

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

std::string mcp_token_hash(const std::string& token) {
    std::string material = "keymaker-mcp-token-v1:" + token;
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

std::string tool_scope(const std::string& tool) {
    return (tool == "ssh_exec" || tool == "list_hosts") ? "ssh" : "kubernetes";
}

std::string scopes_text(const std::vector<std::string>& scopes) {
    std::string out;
    for (const auto& s : scopes) {
        if (!out.empty()) out += "、";
        out += s == "ssh" ? "SSH 主机操作" : (s == "kubernetes" ? "Kubernetes 命令" : s);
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
    std::string severity; // high | medium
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

void analyze_shell_command(const std::string& command, int index, RiskCollector& risk, const std::string& prefix = "") {
    const std::vector<std::string> tokens = tokenize_shell(command);
    const std::string lowered = ascii_lower(command);
    if (tokens.empty()) return;
    auto add = [&](const std::string& severity, const std::string& code, const std::string& title, const std::string& detail) {
        risk.add(severity, code, title, detail, index, prefix);
    };

    bool has_fetch = false;
    for (size_t i = 0; i < tokens.size(); ++i) {
        const std::string tok = tokens[i];
        if (is_shell_op(tok)) continue;
        const std::string b = token_base(tok);
        if (b == "curl" || b == "wget") has_fetch = true;

        if (b == "rm") {
            bool recursive = false, force = false, end_opts = false;
            std::vector<std::string> paths;
            for (size_t j = i + 1; j < tokens.size(); ++j) {
                const std::string& t = tokens[j];
                if (is_shell_op(t)) break;
                if (!end_opts && t == "--") {
                    end_opts = true;
                    continue;
                }
                if (!end_opts && t.size() > 1 && t[0] == '-') {
                    if (t == "--recursive") recursive = true;
                    else if (t == "--force") force = true;
                    else if (t[1] != '-') {
                        if (t.find('r') != std::string::npos) recursive = true;
                        if (t.find('f') != std::string::npos) force = true;
                    }
                    continue;
                }
                paths.push_back(t);
            }
            std::string critical_path;
            for (const auto& p : paths) {
                if (is_critical_delete_path(p)) {
                    critical_path = p;
                    break;
                }
            }
            if (!critical_path.empty()) {
                add("high", "critical_delete", "删除关键系统路径",
                    "rm 将删除关键路径「" + critical_path + "」，可能造成系统或数据不可恢复的损坏");
            } else if (recursive && force) {
                add("high", "rm_rf", "递归强制删除文件", "rm -rf 会不可恢复地删除目标路径下的全部内容");
            } else if (recursive) {
                add("medium", "rm_recursive", "递归删除文件", "rm -r 会删除目标路径下的目录与文件，请确认目标路径无误");
            }
        }

        if (b == "find" && tokens_have_any(std::vector<std::string>(tokens.begin() + static_cast<long>(i), tokens.end()), {"-delete"})) {
            add("high", "find_delete", "批量删除文件（find -delete）", "find -delete 会批量删除匹配到的所有文件，影响范围可能很大");
        }
        if (b == "dd") {
            add("high", "disk_write", "dd 磁盘 / 设备写入", "dd 可直接覆盖磁盘、分区或重要文件，误用会导致数据永久丢失");
        }
        if (starts_with_s(b, "mkfs")) {
            add("high", "format_disk", "格式化文件系统", "mkfs 会格式化目标分区 / 设备，清除其中所有数据");
        }
        if (b == "fdisk" || b == "sfdisk" || b == "sgdisk" || b == "parted" || b == "wipefs" || b == "blkdiscard") {
            add("high", "partition_edit", "修改磁盘分区表", "命令会修改分区表或擦除设备签名，可能导致数据丢失或系统无法启动");
        }
        if (b == "shred") {
            add("medium", "shred", "不可恢复擦除文件（shred）", "shred 会反复覆写文件内容，删除后无法恢复");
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
            } else if (sub == "stop" || sub == "restart" || sub == "disable" || sub == "mask" || sub == "isolate") {
                add("medium", "service_change", "停止 / 重启或禁用系统服务", "systemctl " + sub + " 会中断或禁用系统服务，可能影响业务可用性");
            }
        }
        if (b == "killall" || b == "pkill") {
            add("medium", "kill_many", "批量终止进程", b + " 会按名称终止多个进程，可能中断正在运行的服务");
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
                add("medium", "kill_force", "强制终止进程（SIGKILL）", "SIGKILL 会立即杀死进程且不给其清理机会，可能导致数据损坏");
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
                add("medium", "chmod_recursive", "递归修改文件权限", "chmod -R 会递归修改大量文件的权限，可能破坏服务或安全策略");
            } else if (world) {
                add("medium", "chmod_world", "开放所有用户读写执行权限", "chmod " + mode + " 对所有用户开放该路径的读写执行权限");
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
            if (recursive) add("medium", "chown_recursive", "递归修改文件属主", "chown -R 会递归修改大量文件的所属用户 / 组，可能破坏服务权限");
        }
        if (b == "iptables" || b == "ip6tables" || b == "nft" || b == "ufw") {
            if (b == "ufw") {
                for (size_t j = i + 1; j < tokens.size() && !is_shell_op(tokens[j]); ++j) {
                    if (tokens[j] == "disable" || tokens[j] == "reset") {
                        add("medium", "firewall_change", "修改防火墙规则", "ufw " + tokens[j] + " 会关闭或重置主机防火墙规则");
                        break;
                    }
                }
            } else if (tokens_have_any(std::vector<std::string>(tokens.begin() + static_cast<long>(i), tokens.end()),
                                       {"-f", "--flush", "-a", "-i", "-d", "-p", "flush", "delete", "add", "insert"})) {
                add("medium", "firewall_change", "修改防火墙规则", "命令会变更主机防火墙 / 路由规则，可能导致服务不可达或暴露端口");
            }
        }
        if (b == "crontab") {
            for (size_t j = i + 1; j < tokens.size() && !is_shell_op(tokens[j]); ++j) {
                if (tokens[j] == "-r") {
                    add("medium", "cron_remove", "删除计划任务（crontab -r）", "crontab -r 会删除当前用户的全部定时任务");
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
            add("medium", "sensitive_file_read", "访问敏感系统 / SSH 文件", "命令涉及 " + std::string(sf.label) + "，请确认读取该文件的必要性");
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
        add("medium", "pipe_shell", "将其他命令输出管道到 Shell 执行", "命令把其他命令的输出直接交给 Shell 执行，实际执行内容可能难以预判");
    }
    if (tokens_have_any(tokens, {"eval"})) {
        add("medium", "eval", "动态执行 Shell 字符串（eval）", "eval 会把拼接的字符串当作命令执行，实际行为可能难以核对");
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
        add("medium", "network_upload", "通过网络上传 / 远程复制数据", "命令包含网络上传或远程复制操作（curl 上传参数、scp、rsync 等），可能外传主机数据");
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
            add("medium", "package_remove", "卸载系统 / 全局软件包", "命令会卸载软件包，可能导致依赖该软件的服务不可用");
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
        add("medium", "kubectl_unknown", "无法识别 kubectl 子命令", "命令参数中没有可识别的子命令，请核对完整参数");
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
        add("medium", "kubectl_mutate", "修改 Kubernetes 认证 / 授权配置", "kubectl auth " + sub + " 可能变更集群权限配置");
        return;
    }
    if (verb == "config") {
        static const std::set<std::string> config_read = {
            "get-contexts", "current-context", "view", "get-clusters", "get-users", "get-context", "get-cluster", "get-user",
        };
        if (config_read.count(sub) > 0) return;
        add("medium", "kubectl_mutate", "修改 kubeconfig 配置", "kubectl config " + sub + " 会修改 kubeconfig 配置");
        return;
    }
    if (verb == "rollout") {
        if (sub == "status" || sub == "history") return;
        add("medium", "kubectl_mutate", "变更 Kubernetes 工作负载发布", "kubectl rollout " + sub + " 会重启或回滚工作负载");
        return;
    }
    if (verb == "delete") {
        if (dry_run) {
            add("medium", "kubectl_delete_dry_run", "模拟删除 Kubernetes 资源（dry-run）", "命令仅模拟删除，但请确认参数与实际授权范围一致");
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
            add("medium", "kubectl_mutate", "替换 Kubernetes 资源", "kubectl replace 会变更集群中的资源定义");
        }
        return;
    }
    if (verb == "exec") {
        add("medium", "kubectl_exec", "在 Pod 内执行命令（kubectl exec）", "kubectl exec 会在容器内执行命令，可能修改容器内文件或数据");
        for (size_t i = 0; i < args.size(); ++i) {
            if (args[i] != "--") continue;
            std::string inner;
            for (size_t j = i + 1; j < args.size(); ++j) {
                if (!inner.empty()) inner += " ";
                inner += args[j];
            }
            if (!inner.empty()) analyze_shell_command(inner, index, risk, "kubectl exec 容器内命令：");
            break;
        }
        return;
    }
    if (verb == "cp") {
        add("medium", "kubectl_cp", "在 Pod 与本地之间复制文件（kubectl cp）", "kubectl cp 可能读取容器内文件或写入 / 覆盖容器文件");
        return;
    }
    static const std::set<std::string> mutate = {
        "apply", "create", "patch", "edit", "set", "label", "annotate", "taint", "scale", "autoscale", "expose",
        "run", "cordon", "uncordon", "certificate", "debug",
    };
    if (mutate.count(verb) > 0) {
        add("medium", "kubectl_mutate", "修改 Kubernetes 集群资源", "kubectl " + verb + " 会变更集群状态，请确认目标资源与参数");
        return;
    }
    if (verb == "port-forward") return;
    add("medium", "kubectl_unknown", "其他 kubectl 子命令（" + verb + "）", "该子命令不在只读命令列表中，请核对参数与可能造成的影响");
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
            }
        }
    }
    if (duration_seconds >= kMaxTtlSeconds) {
        risk.add("high", "duration_7d", "请求授权有效期长达 7 天",
                 "令牌将在 7 天内持续有效，一旦泄露或误用影响时间很长，建议缩短有效期");
    } else if (duration_seconds > 86400) {
        risk.add("medium", "duration_long", "请求授权有效期较长",
                 "请求授权 " + format_risk_duration(duration_seconds) + "（超过 24 小时），较长的令牌有效期会扩大误用影响，建议按需缩短");
    }
    if (cmd_count > 48) {
        risk.add("high", "many_commands", "请求包含大量命令",
                 "请求包含 " + std::to_string(cmd_count) + " 条具体命令，授权面很广，请逐条核对");
    } else if (cmd_count > 20) {
        risk.add("medium", "many_commands", "请求包含较多命令",
                 "请求包含 " + std::to_string(cmd_count) + " 条具体命令，请逐条核对后再授权");
    }

    auto rank = [](const std::string& s) { return s == "high" ? 0 : (s == "medium" ? 1 : 2); };
    std::stable_sort(risk.items.begin(), risk.items.end(), [&](const RiskReason& a, const RiskReason& b) {
        const int ra = rank(a.severity), rb = rank(b.severity);
        if (ra != rb) return ra < rb;
        return a.command_index < b.command_index;
    });

    int high_count = 0, medium_count = 0;
    json reasons = json::array();
    for (const auto& r : risk.items) {
        if (r.severity == "high") ++high_count;
        else if (r.severity == "medium") ++medium_count;
        json item;
        item["severity"] = r.severity;
        item["code"] = r.code;
        item["title"] = r.title;
        item["detail"] = r.detail;
        if (r.command_index >= 0) item["command_index"] = r.command_index;
        reasons.push_back(std::move(item));
    }
    const std::string level = high_count > 0 ? "high" : (medium_count > 0 ? "medium" : "low");
    std::string summary;
    if (level == "high") {
        summary = "检测到 " + std::to_string(high_count) + " 项高风险操作";
        if (medium_count > 0) summary += "、" + std::to_string(medium_count) + " 项需注意项";
        summary += "，请务必仔细核对后再授权";
    } else if (level == "medium") {
        summary = "检测到 " + std::to_string(medium_count) + " 项需注意的操作，请核对命令与授权时长";
    } else {
        summary = "未发现明显高风险操作";
    }
    json out;
    out["level"] = level;
    out["summary"] = summary;
    out["high_count"] = high_count;
    out["medium_count"] = medium_count;
    out["reasons"] = std::move(reasons);
    return out;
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
        bool allow_low_risk = true;
        bool allow_high_risk = false;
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
    std::atomic<int> port{0};
    std::atomic<uint64_t> request_seq{0};
    std::mutex ordering_mu;

    Impl(Service& svc, sshclient::SshClientManager& ssh_mgr) : service(svc), ssh(ssh_mgr) {}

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
                    r->client_name = row.value("client_name", "");
                    r->client_version = row.value("client_version", "");
                    r->allow_low_risk = row.value("allow_low_risk", true);
                    r->allow_high_risk = row.value("allow_high_risk", false);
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

    bool ui_locked() {
        try {
            return service.status().value("ui_locked", false);
        } catch (...) {
            return false;
        }
    }

    static void wipe_request(PendingRequest& r) {
        crypto::secure_zero(r.poll_secret);
        crypto::secure_zero(r.token);
        crypto::secure_zero(r.fingerprint_hash);
    }
    static void wipe_grant(Grant& g) {
        crypto::secure_zero(g.token);
        crypto::secure_zero(g.token_hash);
        crypto::secure_zero(g.token_enc);
    }
    static void wipe_rule(AutoRule& r) { crypto::secure_zero(r.fingerprint_hash); }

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
        std::string material = "keymaker-mcp-fingerprint-v1:" + fp;
        std::string digest = crypto::hex_encode(crypto::sha256(material));
        crypto::secure_zero(fp);
        crypto::secure_zero(material);
        return digest;
    }

    std::shared_ptr<PendingRequest> make_request(const std::string& client_name, const std::string& client_version,
                                                 const std::string& fingerprint_hash, const json& commands,
                                                 const std::vector<std::string>& scopes, int64_t duration_seconds,
                                                 const std::string& message) {
        auto req = std::make_shared<PendingRequest>();
        req->seq = ++request_seq;
        req->id = "ar_" + crypto::random_hex(8);
        req->poll_secret = crypto::random_hex(16);
        req->client_name = client_name;
        req->client_version = client_version;
        req->fingerprint_hash = fingerprint_hash;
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
        rule->expires_at = now + bounded;
        try {
            json row;
            row["id"] = rule->id;
            row["fingerprint_hash"] = rule->fingerprint_hash;
            row["client_name"] = rule->client_name;
            row["client_version"] = rule->client_version;
            row["allow_low_risk"] = rule->allow_low_risk;
            row["allow_high_risk"] = rule->allow_high_risk;
            row["created_at"] = rule->created_at;
            row["expires_at"] = rule->expires_at;
            service.mcp_persist_auto_rule(row);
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
        j["created_at"] = r.created_at;
        j["expires_at"] = r.expires_at;
        return j;
    }

    std::shared_ptr<Grant> issue_grant_locked(const std::shared_ptr<PendingRequest>& req, int64_t ttl, bool auto_approved) {
        auto grant = std::make_shared<Grant>();
        grant->id = "g_" + crypto::random_hex(8);
        grant->token = "kmcp_" + crypto::random_hex(24);
        grant->token_hash = mcp_token_hash(grant->token);
        try {
            grant->token_enc = service.mcp_encrypt_secret(grant->token);
        } catch (...) {
        }
        grant->client_name = req->client_name;
        grant->client_version = req->client_version;
        grant->scopes = req->scopes;
        grant->commands = req->commands;
        grant->duration_seconds = ttl;
        grant->created_at = now_s();
        grant->expires_at = grant->created_at + ttl;
        grant->request_id = req->id;
        grant->auto_approved = auto_approved;
        grant->ai_review = req->ai_review;
        grants[grant->id] = grant;
        req->status = "approved";
        req->decided_at = grant->created_at;
        req->token = grant->token;
        req->token_expires_at = grant->expires_at;
        req->grant_id = grant->id;
        req->auto_approved = auto_approved;
        try {
            json row;
            row["id"] = grant->id;
            row["token_hash"] = grant->token_hash;
            row["token_enc"] = grant->token_enc;
            row["client_name"] = grant->client_name;
            row["client_version"] = grant->client_version;
            row["scopes"] = grant->scopes;
            row["commands"] = grant->commands;
            row["duration_seconds"] = grant->duration_seconds;
            row["created_at"] = grant->created_at;
            row["expires_at"] = grant->expires_at;
            row["last_used_at"] = nullptr;
            row["request_id"] = grant->request_id;
            row["auto_approved"] = grant->auto_approved;
            service.mcp_persist_grant(row);
        } catch (...) {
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
                                     " 条命令，风险等级 " + risk_level + "，过滤器低风险=" +
                                     (rule.allow_low_risk ? "允许" : "拒绝") + "、高风险=" +
                                     (rule.allow_high_risk ? "允许" : "拒绝") + "，令牌有效期 " +
                                     std::to_string(grant.duration_seconds) +
                                     " 秒；原始指纹不落盘、不公开）");
        } catch (...) {
        }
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

    struct ParsedKubectlCall {
        std::vector<std::string> args;
        int timeout_seconds = 30;
    };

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
                throw Error("forbidden_argument", "禁止在 MCP kubectl 中使用参数：" + a + "（凭据与目标集群由 Keymaker 托管）", 400);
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
            throw Error("kube_config_missing", "保险库中没有 kubeconfig；请先在 Keymaker 的「Kube 配置」页面导入 ~/.kube 中的配置", 400);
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

    json canonical_ssh_command(int64_t host_id, const std::string& command, bool use_sudo = false) const {
        return {{"tool", "ssh_exec"}, {"host_id", host_id}, {"command", command}, {"sudo", use_sudo}};
    }

    json canonical_kubectl_command(int64_t config_id, const std::vector<std::string>& args) const {
        return {{"tool", "kubectl"}, {"config_id", config_id}, {"args", args}};
    }

    std::string command_key(const json& c) const {
        const std::string tool = c.value("tool", "");
        if (tool == "ssh_exec") {
            return "ssh_exec\n" + std::to_string(c.value("host_id", int64_t{0})) + "\n" +
                   (c.value("sudo", false) ? "sudo" : "plain") + "\n" + c.value("command", "");
        }
        if (tool == "kubectl") {
            return "kubectl\n" + std::to_string(c.value("config_id", int64_t{0})) + "\n" + (c.contains("args") ? c["args"].dump() : "[]");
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
            } else {
                throw Error("invalid_input", "commands 包含未知工具：" + tool + "（仅支持 list_hosts / ssh_exec / list_kube_configs / kubectl）", 400);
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

    struct AutoFilterDecision {
        bool allowed = false;
        bool blocked_by_ai = false;
        bool blocked_by_filter = false;
        std::string risk_level = "low";
    };

    // Combines the static heuristic risk, the AI review (when configured/enabled; skipped results are ignored),
    // and the per-rule low/high-risk filter switches. Medium risk is grouped with the high-risk switch.
    AutoFilterDecision evaluate_auto_approval_locked(const AutoRule& rule, const json& commands, int64_t duration_seconds,
                                                     const json& ai_review) const {
        auto severity = [](const std::string& level) -> int {
            return level == "high" ? 2 : (level == "medium" ? 1 : 0);
        };
        const json static_risk = analyze_mcp_risk(commands, duration_seconds);
        int sev = severity(static_risk.value("level", "low"));
        bool ai_error = false;
        bool ai_block_signal = false;
        if (ai_review.is_object()) {
            const std::string status = ai_review.value("status", "");
            if (status == "error") {
                ai_error = true; // fail closed: review unavailable, never auto-approve
            } else if (status == "ok") {
                const std::string verdict = ai_review.value("verdict", "");
                const int ai_sev = severity(ai_review.value("risk_level", "low"));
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
        AutoFilterDecision out;
        out.risk_level = sev == 0 ? "low" : (sev == 1 ? "medium" : "high");
        const bool filter_allows = sev == 0 ? rule.allow_low_risk : rule.allow_high_risk;
        out.blocked_by_filter = !filter_allows;
        // AI block/high escalates risk to high and therefore requires the high-risk switch; only an AI
        // review error is a hard fail-closed block. When high-risk auto approval is explicitly enabled,
        // the filter decides and AI's risk/verdict has already participated in the effective risk level.
        out.blocked_by_ai = ai_error || (ai_block_signal && !filter_allows);
        out.allowed = filter_allows && !ai_error;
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
                evaluate_auto_approval_locked(rule, r->commands, r->duration_seconds, r->ai_review);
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
        // Do not disclose whether the vault or UI is locked to external agents. Without an active
        // fingerprint auto-approval rule a locked request is simply denied; a matching rule still
        // auto-approves directly while the vault is unlocked (UI-only lock).
        if (!vault_unlocked()) throw Error("denied", "MCP 授权请求被拒绝", 403);
        ensure_persisted_loaded();
        const bool ui_locked_now = ui_locked();
        std::string client_name = trim_copy(json_string_arg(params, "client_name", "MCP Agent"));
        if (client_name.empty()) client_name = "MCP Agent";
        if (client_name.size() > 80) throw Error("invalid_input", "client_name 过长（最多 80 个字符）", 400);
        std::string client_version = trim_copy(json_string_arg(params, "client_version", ""));
        if (client_version.size() > 40) client_version.resize(40);
        const std::string fingerprint_hash = fingerprint_hash_arg(params, "授权请求");
        std::string message = trim_copy(json_string_arg(params, "message", ""));
        if (message.size() > 500) throw Error("invalid_input", "message 过长（最多 500 个字符）", 400);
        const json commands_in = params.contains("commands") ? params["commands"] : json(nullptr);
        auto normalized = normalize_commands(commands_in);
        const int64_t duration = parse_duration_seconds(params, "授权请求");
        const json ai_review = ai_review_commands(normalized.first, duration, client_name);
        std::shared_ptr<PendingRequest> req;
        std::shared_ptr<Grant> grant;
        std::shared_ptr<AutoRule> matched_rule;
        AutoFilterDecision auto_decision;
        bool auto_approved = false;
        {
            std::lock_guard<std::mutex> lk(mu);
            prune_locked();
            matched_rule = find_auto_rule_locked(fingerprint_hash);
            if (matched_rule) {
                auto_decision = evaluate_auto_approval_locked(*matched_rule, normalized.first, duration, ai_review);
            }
            if (!matched_rule && ui_locked_now) throw Error("denied", "MCP 授权请求被拒绝", 403);
            if (matched_rule && !auto_decision.allowed && ui_locked_now) throw Error("denied", "MCP 授权请求被拒绝", 403);
            if (matched_rule && auto_decision.allowed) {
                req = make_request(client_name, client_version, fingerprint_hash, normalized.first, normalized.second,
                                   duration, message);
                req->ai_review = ai_review;
                grant = issue_grant_locked(req, std::min<int64_t>(duration, kMaxAutoApproveSeconds), true);
                auto_approved = true;
            } else {
                int pending_count = 0;
                for (const auto& kv : requests) {
                    if (kv.second->status == "pending") ++pending_count;
                }
                if (pending_count >= 8) throw Error("too_many_requests", "待处理的 MCP 授权请求过多，请先在 Keymaker 窗口中处理", 429);
                req = make_request(client_name, client_version, fingerprint_hash, normalized.first, normalized.second,
                                   duration, message);
                req->ai_review = ai_review;
            }
        }
        if (auto_approved) audit_auto_approve(*req, *grant, *matched_rule, auto_decision.risk_level);
        else app_attention::request();
        json out;
        out["request_id"] = req->id;
        out["poll_secret"] = req->poll_secret;
        out["status"] = auto_approved ? "approved" : "pending";
        out["expires_at"] = req->expires_at;
        out["duration_seconds"] = auto_approved ? grant->duration_seconds : req->duration_seconds;
        if (auto_approved && grant->duration_seconds != req->duration_seconds) {
            out["requested_duration_seconds"] = req->duration_seconds;
        }
        out["commands"] = req->commands;
        out["scopes"] = req->scopes;
        out["client_name"] = req->client_name;
        out["auto_approved"] = auto_approved;
        if (auto_approved) {
            out["token"] = grant->token;
            out["token_expires_at"] = grant->expires_at;
            out["auto_rule_id"] = matched_rule->id;
            out["auto_approval_risk_level"] = auto_decision.risk_level;
            out["approval_hint"] = "已按请求者指纹自动授权规则自动批准（风险等级 " + auto_decision.risk_level +
                                   " 符合过滤器；可在 MCP 接口页面查看或撤销该规则；指纹不显示、不落盘）";
        } else if (matched_rule) {
            out["auto_approval_blocked_by_ai"] = auto_decision.blocked_by_ai;
            out["auto_approval_blocked_by_filter"] = auto_decision.blocked_by_filter;
            out["auto_approval_risk_level"] = auto_decision.risk_level;
            std::string hint;
            if (auto_decision.blocked_by_ai) {
                hint = "AI 安全预审核未通过（建议阻止、高风险或审核失败），已暂停请求者指纹自动授权";
            }
            if (auto_decision.blocked_by_filter) {
                const std::string risk_zh = auto_decision.risk_level == "low"
                                                ? "低风险"
                                                : (auto_decision.risk_level == "medium" ? "中风险" : "高风险");
                const std::string filter_note = "当前请求风险等级为" + risk_zh + "，未通过自动授权过滤器（低风险=" +
                                                (matched_rule->allow_low_risk ? "允许" : "拒绝") + "，高风险=" +
                                                (matched_rule->allow_high_risk ? "允许" : "拒绝") + "）";
                if (!hint.empty()) hint += "；";
                hint += filter_note + "，已转为人工确认";
            }
            hint += "；请在 Keymaker 窗口弹出的授权对话框中人工核对并决定是否允许";
            out["approval_hint"] = hint;
        } else {
            out["approval_hint"] = "请在 Keymaker 窗口弹出的授权对话框中核对命令列表与授权时长，并允许或拒绝该请求";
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
        out["commands"] = r.commands;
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
            if (git != grants.end()) return git->second;
            fail_status = "expired";
            return nullptr;
        }
        fail_status = req->status == "denied" ? "denied" : "expired";
        return nullptr;
    }

    json tool_list_hosts(const json& args) {
        if (!args.is_object()) throw Error("invalid_input", "arguments 必须为对象", 400);
        std::string kind_filter = json_string_arg(args, "kind", "");
        if (!kind_filter.empty() && kind_filter != "standard" && kind_filter != "kubernetes") {
            throw Error("invalid_input", "kind 必须为 standard 或 kubernetes", 400);
        }
        json listed = service.list_hosts();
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
            tool["description"] = "列出 Keymaker 中登记的远程主机（只返回连接元数据，不包含任何密钥、口令、密码或指纹）。可按 kind（standard / kubernetes）过滤。仅当授权命令列表包含 list_hosts 时可用。";
            tool["inputSchema"] = schema;
            tools.push_back(tool);
        }
        if (commands_contain_tool(commands, "ssh_exec")) {
            json props = json::object();
            json v;
            v = json::object(); v["type"] = "integer"; v["description"] = "list_hosts 返回的主机 id"; props["host_id"] = v;
            v = json::object(); v["type"] = "string"; v["description"] = "要在远程主机执行的 shell 命令（必须与授权命令列表中列出的命令完全一致）"; props["command"] = v;
            v = json::object(); v["type"] = "boolean"; v["default"] = false; v["description"] = "为 true 时以 sudo 非交互方式执行整条命令（由 Keymaker 内部向 sudo 提供主机保存的 sudo 密码；需在授权命令列表中一并批准 sudo 标记）"; props["sudo"] = v;
            v = json::object(); v["type"] = "number"; v["minimum"] = 1; v["maximum"] = 300; v["default"] = 30; props["timeout_seconds"] = v;
            v = json::object(); v["type"] = "integer"; v["minimum"] = 1024; v["maximum"] = 4194304; v["default"] = 1048576; props["max_output_bytes"] = v;
            json schema = json::object();
            schema["type"] = "object";
            schema["properties"] = props;
            schema["required"] = json::array({"host_id", "command"});
            schema["additionalProperties"] = false;
            json tool = json::object();
            tool["name"] = "ssh_exec";
            tool["description"] = "使用 Keymaker 托管的主机凭据（密钥或已保存密码，自动支持多级跳板链）在指定 SSH 主机上执行一条非交互命令，返回 stdout、stderr、退出码与耗时；不会向调用方暴露密钥或密码。sudo=true 时以 sudo 非交互方式执行整条命令（Keymaker 在内部向 sudo 提供主机保存的 sudo 密码，未单独设置时对密码认证主机使用登录密码；NOPASSWD 主机可无密码；密码不会传给命令或返回给调用方）。仅允许执行授权命令列表中明确列出的 host_id + command + sudo 组合。";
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
            tool["description"] = "列出 Keymaker 保险库中保存的 kubeconfig 摘要（id、名称、文件名、当前上下文、集群/上下文/用户数量）；不返回 kubeconfig 正文或任何凭据。仅当授权命令列表包含 list_kube_configs 时可用。";
            tool["inputSchema"] = schema;
            tools.push_back(tool);
        }
        if (commands_contain_tool(commands, "kubectl")) {
            json props = json::object();
            json v;
            v = json::object(); v["type"] = "integer"; v["description"] = "要使用的 kubeconfig id（可用 list_kube_configs 查询）"; props["config_id"] = v;
            v = json::object(); v["type"] = "string"; v["description"] = "kubeconfig 的 id / 名称 / 文件名（与 config_id 二选一）"; props["config"] = v;
            v = json::object();
            v["type"] = "array";
            json items = json::object(); items["type"] = "string";
            v["items"] = items;
            v["minItems"] = 1;
            v["maxItems"] = 64;
            v["description"] = "kubectl 参数数组，例如 [\"get\",\"pods\",\"-A\"]、[\"logs\",\"-n\",\"prod\",\"--tail=200\",\"web-0\"]、[\"scale\",\"deployment/web\",\"-n\",\"prod\",\"--replicas=2\"]、[\"rollout\",\"restart\",\"deployment/web\",\"-n\",\"prod\"]、[\"delete\",\"pod\",\"job-x\",\"-n\",\"default\",\"--wait=false\"]（必须与授权命令列表中列出的 args 完全一致）";
            props["args"] = v;
            v = json::object(); v["type"] = "number"; v["minimum"] = 1; v["maximum"] = 300; v["default"] = 30; props["timeout_seconds"] = v;
            json schema = json::object();
            schema["type"] = "object";
            schema["properties"] = props;
            schema["required"] = json::array({"args"});
            schema["additionalProperties"] = false;
            json tool = json::object();
            tool["name"] = "kubectl";
            tool["description"] = "使用 Keymaker 保险库中保存的 kubeconfig 在本机执行 kubectl 命令，可覆盖 Pod 列表、日志、Events、扩缩容、滚动重启、删除 Pod、非交互 exec（kubectl exec -n <ns> <pod> -- <command...>）及其他 kubectl 操作；返回 stdout、stderr、退出码与耗时。临时 kubeconfig 文件仅由 Keymaker 在内部传给 kubectl 并在执行后立即删除，凭据不会返回给调用方；禁止覆盖 kubeconfig / 凭据参数，禁止 kubectl config view。仅允许执行授权命令列表中明确列出的 config + args 组合。";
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
        if (name == "list_kube_configs") {
            if (!has_scope(grant.scopes, "kubernetes")) throw Error("forbidden_scope", "当前授权不包含 Kubernetes 命令权限", 403);
            return tool_list_kube_configs(args);
        }
        if (name == "kubectl") {
            if (!has_scope(grant.scopes, "kubernetes")) throw Error("forbidden_scope", "当前授权不包含 Kubernetes 命令权限", 403);
            return tool_kubectl(args, grant.client_name);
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
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        impl.prune_locked();
        auto it = impl.requests.find(id);
        if (it == impl.requests.end()) throw Error("not_found", "授权请求不存在或已过期", 404);
        req = it->second;
        if (req->status != "pending") {
            throw Error("invalid_state", req->status == "expired" ? "授权请求已过期" : "授权请求已处理", 409);
        }
        ttl = req->duration_seconds;
        if (params.is_object() && params.contains("ttl_seconds") && !params["ttl_seconds"].is_null()) {
            if (!params["ttl_seconds"].is_number_integer()) throw Error("invalid_input", "ttl_seconds 必须为整数", 400);
            ttl = params["ttl_seconds"].get<int64_t>();
        }
        if (ttl < kMinTtlSeconds || ttl > kMaxTtlSeconds) {
            throw Error("invalid_input", "授权有效期需在 60 秒到 7 天之间", 400);
        }
        grant = impl.issue_grant_locked(req, ttl, false);
        if (auto_window > 0) {
            auto_rule = impl.upsert_auto_rule_locked(*req, auto_window, auto_allow_low_risk, auto_allow_high_risk);
            queued_auto = impl.approve_pending_requests_for_rule_locked(*auto_rule);
        }
    }
    impl.cv.notify_all();
    const size_t cmd_count = req->commands.is_array() ? req->commands.size() : 0;
    try {
        impl.service.record_audit("mcp.authorize", "mcp", std::nullopt, req->client_name,
                                  "授权 MCP 客户端「" + req->client_name + "」执行 " + std::to_string(cmd_count) +
                                      " 条命令（范围：" + scopes_text(req->scopes) + "，请求时长 " +
                                      std::to_string(req->duration_seconds) + " 秒，批准有效期 " + std::to_string(ttl) + " 秒）");
    } catch (...) {
    }
    if (auto_rule && auto_window > 0) {
        const std::string source = auto_rule->client_name + (auto_rule->client_version.empty() ? "" : " v" + auto_rule->client_version);
        try {
            impl.service.record_audit("mcp.auto_rule", "mcp", std::nullopt, auto_rule->client_name,
                                      "为 MCP 请求者指纹开启自动授权规则（客户端「" + source + "」，" +
                                          std::to_string(auto_window) + " 秒内按风险过滤器自动批准携带同一指纹的后续授权申请（低风险=" +
                                          (auto_rule->allow_low_risk ? "允许" : "拒绝") + "，高风险=" +
                                          (auto_rule->allow_high_risk ? "允许" : "拒绝") + "），最长 24 小时；仅保存不可逆指纹摘要用于跨重启复用，原始指纹不落盘、不公开）");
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
    std::shared_ptr<Impl::PendingRequest> req;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        impl.prune_locked();
        auto it = impl.requests.find(id);
        if (it == impl.requests.end()) throw Error("not_found", "授权请求不存在或已过期", 404);
        req = it->second;
        if (req->status != "pending") {
            throw Error("invalid_state", req->status == "expired" ? "授权请求已过期" : "授权请求已处理", 409);
        }
        req->status = "denied";
        req->decided_at = now_s();
    }
    impl.cv.notify_all();
    try {
        impl.service.record_audit("mcp.deny", "mcp", std::nullopt, req->client_name,
                                  "拒绝 MCP 客户端「" + req->client_name + "」的访问请求");
    } catch (...) {
    }
    return {{"denied", true}, {"request", impl.pending_json(*req)}};
}

json McpManager::list_grants() {
    Impl& impl = *impl_;
    impl.ensure_persisted_loaded();
    std::lock_guard<std::mutex> lk(impl.mu);
    impl.prune_locked();
    json arr = json::array();
    for (const auto& kv : impl.grants) arr.push_back(impl.grant_json(*kv.second));
    return {{"grants", arr}, {"now", now_s()}};
}

json McpManager::revoke_grant(const std::string& id) {
    Impl& impl = *impl_;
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

json McpManager::revoke_auto_rule(const std::string& id) {
    Impl& impl = *impl_;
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
    out["scopes"] = json::array({{{"id", "ssh"}, {"label", "SSH 主机操作"}}, {{"id", "kubernetes"}, {"label", "Kubernetes 命令"}}});
    return out;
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
                res.headers.emplace_back("WWW-Authenticate", "Bearer realm=\"keymaker-mcp\"");
                res.body = rpc_error(id, -32002, "MCP 访问令牌无效、已过期或已被撤销；如需重新授权请先不带令牌调用 initialize，或通过 /mcp/auth/request 发起授权请求");
                return res;
            }
        }
        if (!grant) {
            // Do not reveal vault/UI lock state. A request that cannot be auto-approved while locked is
            // rejected the same way as an explicit user denial.
            if (!impl.vault_unlocked()) {
                res.http_status = 403;
                res.body = rpc_error(id, -32003, "用户拒绝了 MCP 访问授权");
                return res;
            }
            const bool ui_locked_now = impl.ui_locked();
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
            try {
                if (auth_src.contains("message") && !auth_src["message"].is_null()) {
                    if (!auth_src["message"].is_string()) throw Error("invalid_input", "message 必须为字符串", 400);
                    req_message = trim_copy(auth_src["message"].get<std::string>());
                    if (req_message.empty()) req_message = "MCP initialize";
                    if (req_message.size() > 500) throw Error("invalid_input", "message 过长（最多 500 个字符）", 400);
                }
                req_fingerprint_hash = impl.fingerprint_hash_arg(auth_src, "initialize 授权请求");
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
            const json ai_review = impl.ai_review_commands(req_commands, req_duration, cname);
            std::shared_ptr<Impl::PendingRequest> req;
            std::shared_ptr<Impl::AutoRule> matched_rule;
            Impl::AutoFilterDecision auto_decision;
            bool auto_approved = false;
            bool denied_locked = false;
            {
                std::lock_guard<std::mutex> lk(impl.mu);
                impl.prune_locked();
                matched_rule = impl.find_auto_rule_locked(req_fingerprint_hash);
                if (matched_rule) {
                    auto_decision = impl.evaluate_auto_approval_locked(*matched_rule, req_commands, req_duration, ai_review);
                }
                if (matched_rule && auto_decision.allowed) {
                    req = impl.make_request(cname, cver, req_fingerprint_hash, req_commands, req_scopes, req_duration, req_message);
                    req->ai_review = ai_review;
                    grant = impl.issue_grant_locked(req, std::min<int64_t>(req_duration, kMaxAutoApproveSeconds), true);
                    auto_approved = true;
                } else if (ui_locked_now) {
                    denied_locked = true;
                } else {
                    int pending_count = 0;
                    for (const auto& kv : impl.requests) {
                        if (kv.second->status == "pending") ++pending_count;
                    }
                    if (pending_count >= 8) {
                        res.http_status = 429;
                        res.body = rpc_error(id, -32000, "Too many pending MCP authorization requests");
                        return res;
                    }
                    req = impl.make_request(cname, cver, req_fingerprint_hash, req_commands, req_scopes, req_duration, req_message);
                    req->ai_review = ai_review;
                }
            }
            if (denied_locked) {
                res.http_status = 403;
                res.body = rpc_error(id, -32003, "用户拒绝了 MCP 访问授权");
                return res;
            }
            if (auto_approved) {
                impl.audit_auto_approve(*req, *grant, *matched_rule, auto_decision.risk_level);
            } else {
                app_attention::request();
                std::string fail_status;
                grant = impl.wait_for_grant(req, fail_status);
                if (!grant) {
                    if (fail_status == "denied") {
                        res.http_status = 403;
                        res.body = rpc_error(id, -32003, "用户拒绝了 MCP 访问授权");
                    } else {
                        res.http_status = 408;
                        res.body = rpc_error(id, -32001, "等待用户授权超时，请重试并确认 Keymaker 窗口中的授权弹窗");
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
        result["serverInfo"] = {{"name", "keymaker"}, {"version", "1.0.0"}};
        result["instructions"] =
            "Keymaker MCP 提供受用户授权保护的 SSH 主机与 Kubernetes 操作。授权请求必须携带明确的命令列表（commands）、授权时长（duration_seconds）与请求者指纹（fingerprint，8–256 个可见 ASCII 字符）；"
            "指纹仅用于服务端内存中的来源匹配，不落盘、不公开、不外泄，同一指纹在自动授权规则有效期内（最长 24 小时）可被默认批准追加授权。"
            "用户会在 Keymaker 弹窗中逐条核对后决定是否允许；令牌只能执行已授权命令列表中的具体命令，未列出的命令会被拒绝。"
            "ssh_exec 可传 sudo:true 以 sudo 非交互执行整条命令（密码由 Keymaker 内部提供，不返回给调用方），但 sudo 命令也必须在授权请求的 commands 中携带 sudo:true 一并批准。"
            "所有 SSH 密钥、口令、主机密码与 kubeconfig 内容均由 Keymaker 保管，不会通过工具返回。";
        res.body = rpc_result(id, result);
        res.headers.emplace_back("Mcp-Session-Id", grant->token);
        res.headers.emplace_back("X-Keymaker-Mcp-Token", grant->token);
        res.headers.emplace_back("X-Keymaker-Mcp-Token-Expires", std::to_string(grant->expires_at));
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
        res.headers.emplace_back("WWW-Authenticate", "Bearer realm=\"keymaker-mcp\"");
        res.body = rpc_error(id, -32002, "未授权：缺少或无效的 MCP 访问令牌（请先通过 Keymaker 授权弹窗或 /mcp/auth/request 获取 token）");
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
        const bool known_tool = tool_name == "list_hosts" || tool_name == "ssh_exec" || tool_name == "list_kube_configs" || tool_name == "kubectl";
        if (!known_tool) {
            res.body = rpc_error(id, -32602, "Unknown tool: " + tool_name);
            return res;
        }
        if (!impl.commands_contain_tool(grant->commands, tool_name)) {
            res.body = rpc_error(id, -32002, "当前 MCP 授权的命令列表不包含工具 " + tool_name + "（请重新发起授权请求并在命令列表中明确列出）");
            return res;
        }
        // Enforce the approved command whitelist (exact host + command / config + args).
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
            } else if (tool_name == "kubectl") {
                Impl::ParsedKubectlCall kc = impl.parse_kubectl_call(args);
                json selected = impl.resolve_kube_config_selection(args);
                call_cmd = impl.canonical_kubectl_command(selected["id"].get<int64_t>(), kc.args);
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

} // namespace km
