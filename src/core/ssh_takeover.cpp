#include "ssh_takeover.h"

#include "app_attention.h"
#include "crypto.h"
#include "error.h"
#include "fsutil.h"
#include "sshconfig.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#ifdef __APPLE__
#include <libproc.h>
#include <mach-o/dyld.h>
#endif
#endif

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace keybox::sshtakeover {
namespace {

constexpr uint8_t kAgentFailure = 5;
constexpr uint8_t kAgentRequestIdentities = 11;
constexpr uint8_t kAgentIdentitiesAnswer = 12;
constexpr uint8_t kAgentSignRequest = 13;
constexpr uint8_t kAgentSignResponse = 14;
constexpr uint8_t kAgentExtension = 27;
constexpr size_t kMaxAgentMessage = 256 * 1024;
constexpr size_t kMaxAskpassLine = 64 * 1024;
constexpr int kApprovalTimeoutSeconds = 120;
constexpr int kMaxPendingApprovals = 32;

void append_json_escaped(std::string& out, const std::string& value) {
    static const char* hex = "0123456789abcdef";
    for (unsigned char c : value) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(static_cast<char>(c));
        } else if (c == '\b') {
            out += "\\b";
        } else if (c == '\f') {
            out += "\\f";
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\r') {
            out += "\\r";
        } else if (c == '\t') {
            out += "\\t";
        } else if (c < 0x20) {
            out += "\\u00";
            out.push_back(hex[(c >> 4) & 0xf]);
            out.push_back(hex[c & 0xf]);
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
}

std::string shell_single_quote(const std::string& value) {
    std::string out = "'";
    for (char c : value) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

int64_t now_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string takeover_home_for_ssh_dir(const std::string& ssh_dir) {
    std::string trimmed = ssh_dir;
    while (trimmed.size() > 1 && (trimmed.back() == '/' || trimmed.back() == '\\')) trimmed.pop_back();
    fs::path parent = fs::path(trimmed).parent_path();
    if (!parent.empty() && parent.string() != "/") return parent.string();
    return fsutil::home_dir();
}

#ifndef _WIN32

struct WireWriter {
    std::string buf;
    void u8(uint8_t v) { buf.push_back(static_cast<char>(v)); }
    void u32(uint32_t v) {
        buf.push_back(static_cast<char>((v >> 24) & 0xff));
        buf.push_back(static_cast<char>((v >> 16) & 0xff));
        buf.push_back(static_cast<char>((v >> 8) & 0xff));
        buf.push_back(static_cast<char>(v & 0xff));
    }
    void str(std::string_view s) {
        u32(static_cast<uint32_t>(s.size()));
        buf.append(s.data(), s.size());
    }
};

struct WireReader {
    explicit WireReader(std::string_view d) : data(d) {}
    std::string_view data;
    size_t pos = 0;
    bool u32(uint32_t& out) {
        if (data.size() - pos < 4) return false;
        out = (static_cast<uint8_t>(data[pos]) << 24) | (static_cast<uint8_t>(data[pos + 1]) << 16) |
              (static_cast<uint8_t>(data[pos + 2]) << 8) | static_cast<uint8_t>(data[pos + 3]);
        pos += 4;
        return true;
    }
    bool str(std::string& out) {
        uint32_t n = 0;
        if (!u32(n)) return false;
        if (data.size() - pos < n) return false;
        out.assign(data.data() + pos, n);
        pos += n;
        return true;
    }
};

bool recv_exact(int fd, char* out, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::recv(fd, out + off, len - off, 0);
        if (n == 0) return false;
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

bool send_all(int fd, const char* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::send(fd, data + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

bool read_agent_message(int fd, std::string& payload) {
    char hdr[4];
    if (!recv_exact(fd, hdr, 4)) return false;
    uint32_t len = (static_cast<uint8_t>(hdr[0]) << 24) | (static_cast<uint8_t>(hdr[1]) << 16) |
                   (static_cast<uint8_t>(hdr[2]) << 8) | static_cast<uint8_t>(hdr[3]);
    if (len == 0 || len > kMaxAgentMessage) return false;
    payload.assign(len, '\0');
    return recv_exact(fd, payload.data(), len);
}

bool send_agent_message(int fd, const std::string& payload) {
    WireWriter hdr;
    hdr.u32(static_cast<uint32_t>(payload.size()));
    return send_all(fd, hdr.buf.data(), hdr.buf.size()) &&
           send_all(fd, payload.data(), payload.size());
}

bool send_agent_failure(int fd) {
    WireWriter w;
    w.u8(kAgentFailure);
    return send_agent_message(fd, w.buf);
}

void configure_client_socket(int fd) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    timeval tv{};
    tv.tv_sec = 10;
    tv.tv_usec = 0;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

int peer_pid_of(int fd) {
    const uid_t uid = ::getuid();
#ifdef __APPLE__
    uid_t euid = 0;
    gid_t egid = 0;
    if (::getpeereid(fd, &euid, &egid) != 0 || euid != uid) return -1;
    pid_t pid = 0;
    socklen_t len = sizeof(pid);
    if (::getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) != 0) return -1;
    return static_cast<int>(pid);
#else
    struct ucred cred {};
    socklen_t len = sizeof(cred);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) return -1;
    if (cred.uid != uid) return -1;
    return static_cast<int>(cred.pid);
#endif
}

struct ProcInfo {
    int pid = 0;
    int ppid = 0;
    uint64_t tty = 0;
    uint64_t start = 0;
};

std::optional<ProcInfo> proc_info(int pid) {
    if (pid <= 0) return std::nullopt;
#ifdef __APPLE__
    struct proc_bsdinfo bi {};
    int r = ::proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof(bi));
    if (r <= 0) return std::nullopt;
    ProcInfo p;
    p.pid = static_cast<int>(bi.pbi_pid);
    p.ppid = static_cast<int>(bi.pbi_ppid);
    p.tty = bi.e_tdev;
    p.start = bi.pbi_start_tvsec * 1000ULL + bi.pbi_start_tvusec / 1000ULL;
    return p;
#else
    std::string path = "/proc/" + std::to_string(pid) + "/stat";
    std::string stat;
    {
        FILE* f = std::fopen(path.c_str(), "r");
        if (!f) return std::nullopt;
        char buf[4096];
        size_t n = std::fread(buf, 1, sizeof(buf) - 1, f);
        std::fclose(f);
        if (n == 0) return std::nullopt;
        buf[n] = '\0';
        stat = buf;
    }
    size_t rp = stat.rfind(')');
    if (rp == std::string::npos) return std::nullopt;
    std::istringstream iss(stat.substr(rp + 1));
    std::vector<std::string> fields;
    std::string tok;
    while (iss >> tok) fields.push_back(tok);
    if (fields.size() < 20) return std::nullopt;
    try {
        ProcInfo p;
        p.pid = pid;
        p.ppid = std::stoi(fields[1]);
        p.tty = static_cast<uint64_t>(std::stoll(fields[4]) & 0xffffffffLL);
        p.start = std::stoull(fields[19]);
        return p;
    } catch (...) {
        return std::nullopt;
    }
#endif
}

std::string proc_name_of(int pid) {
#ifdef __APPLE__
    char name[2 * MAXCOMLEN + 1] = {0};
    if (::proc_name(pid, name, sizeof(name)) > 0) return std::string(name);
    return {};
#else
    std::string path = "/proc/" + std::to_string(pid) + "/comm";
    FILE* f = std::fopen(path.c_str(), "r");
    if (!f) return {};
    char buf[256];
    size_t n = std::fread(buf, 1, sizeof(buf) - 1, f);
    std::fclose(f);
    std::string s(buf, n);
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
#endif
}

struct SessionIdentity {
    std::string key;
    std::string label;
};

SessionIdentity session_for_peer(int peer_pid) {
    SessionIdentity out;
    if (peer_pid <= 0) {
        out.key = "anonymous";
        out.label = "未知终端会话";
        return out;
    }
    std::vector<ProcInfo> chain;
    int cur = peer_pid;
    for (int i = 0; i < 64 && cur > 1; ++i) {
        auto info = proc_info(cur);
        if (!info) break;
        chain.push_back(*info);
        if (info->ppid <= 1) break;
        cur = info->ppid;
    }
    const ProcInfo* top_tty = nullptr;
    for (const auto& p : chain) {
        if (p.tty != 0 && p.tty != 0xffffffffULL) top_tty = &p;
    }
    if (top_tty) {
        out.key = "tty:" + std::to_string(top_tty->tty) + ":" + std::to_string(top_tty->pid) + ":" +
                  std::to_string(top_tty->start);
        out.label = "终端会话（tty " + std::to_string(top_tty->tty) + "，pid " + std::to_string(top_tty->pid) + "）";
    } else {
        const ProcInfo anchor = chain.size() > 1 ? chain[1] : (chain.empty() ? ProcInfo{peer_pid, 0, 0, 0} : chain[0]);
        out.key = "proc:" + std::to_string(anchor.pid) + ":" + std::to_string(anchor.start);
        out.label = "进程会话（pid " + std::to_string(anchor.pid) + "）";
    }
    return out;
}

bool is_password_prompt(const std::string& prompt) {
    std::string lower = prompt;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (lower.find("passphrase") != std::string::npos || lower.find("verification") != std::string::npos ||
        lower.find("one-time") != std::string::npos || lower.find("otp") != std::string::npos ||
        lower.find("token") != std::string::npos || lower.find("指纹") != std::string::npos ||
        lower.find("验证码") != std::string::npos) {
        return false;
    }
    if (lower.find("password") != std::string::npos || lower.find("口令") != std::string::npos ||
        lower.find("密码") != std::string::npos) {
        return true;
    }
    return false;
}

bool ensure_runtime_dir(const std::string& dir, std::string& error) {
    struct stat st {};
    if (::lstat(dir.c_str(), &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            error = "运行时路径不是目录: " + dir;
            return false;
        }
        if (st.st_uid != ::getuid()) {
            error = "运行时目录权限不属于当前用户: " + dir;
            return false;
        }
        if ((st.st_mode & 0077) != 0) ::chmod(dir.c_str(), 0700);
        return true;
    }
    if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {
        error = "无法创建运行时目录 " + dir + ": " + std::strerror(errno);
        return false;
    }
    return true;
}

int make_unix_listener(const std::string& path, std::string& error) {
    struct sockaddr_un addr {};
    if (path.size() >= sizeof(addr.sun_path)) {
        error = "Unix socket 路径过长: " + path;
        return -1;
    }
    ::unlink(path.c_str());
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        error = std::string("无法创建 socket: ") + std::strerror(errno);
        return -1;
    }
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.c_str(), path.size());
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        error = std::string("无法绑定 socket ") + path + ": " + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    ::chmod(path.c_str(), 0600);
    if (::listen(fd, 16) != 0) {
        error = std::string("无法监听 socket: ") + std::strerror(errno);
        ::close(fd);
        ::unlink(path.c_str());
        return -1;
    }
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    return fd;
}

int connect_unix_socket(const std::string& path, int timeout_ms) {
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr {};
    if (path.size() >= sizeof(addr.sun_path)) {
        ::close(fd);
        return -1;
    }
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.c_str(), path.size());
    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    return fd;
}

std::string find_real_ssh(const std::string& skip_dir) {
    const char* path_env = std::getenv("PATH");
    std::string path = path_env ? path_env : "";
    std::string skip_norm = fs::weakly_canonical(skip_dir).string();
    size_t start = 0;
    while (start <= path.size()) {
        size_t colon = path.find(':', start);
        std::string dir = path.substr(start, colon == std::string::npos ? std::string::npos : colon - start);
        start = colon == std::string::npos ? path.size() + 1 : colon + 1;
        if (dir.empty()) continue;
        std::string cand = (fs::path(dir) / "ssh").string();
        std::error_code ec;
        if (!fs::is_regular_file(cand, ec)) continue;
        if (::access(cand.c_str(), X_OK) != 0) continue;
        std::string norm = fs::weakly_canonical(cand).string();
        if (!skip_norm.empty() && norm.rfind(skip_norm + "/", 0) == 0) continue;
        return norm;
    }
    if (::access("/usr/bin/ssh", X_OK) == 0) return "/usr/bin/ssh";
    return "ssh";
}

struct ShellIntegration {
    std::string home_dir;
    std::string bin_dir;
    std::string shim_path;
    std::string askpass_path;
    std::string rc_path;
    std::string real_ssh;
    std::string state_path;
    std::vector<std::string> warnings;
};

std::string choose_rc_path(const std::string& home) {
    const char* shell_env = std::getenv("SHELL");
    std::string shell = shell_env ? fs::path(shell_env).filename().string() : "";
    if (shell.empty()) {
#ifdef __APPLE__
        shell = "zsh";
#else
        shell = "bash";
#endif
    }
    if (shell.find("zsh") != std::string::npos) return (fs::path(home) / ".zshrc").string();
    if (shell.find("bash") != std::string::npos) {
        std::string bashrc = (fs::path(home) / ".bashrc").string();
        if (fsutil::is_regular_file(bashrc)) return bashrc;
        std::string profile = (fs::path(home) / ".bash_profile").string();
        if (fsutil::is_regular_file(profile)) return profile;
        return bashrc;
    }
    return (fs::path(home) / ".profile").string();
}

bool replace_rc_block(const std::string& path, const std::string& block, std::vector<std::string>& warnings) {
    std::error_code ec;
    auto st = fs::symlink_status(path, ec);
    bool exists = !ec && st.type() != fs::file_type::not_found;
    if (exists && st.type() != fs::file_type::regular) {
        warnings.push_back("跳过非普通文件的 shell 配置: " + path);
        return false;
    }
    std::string content;
    unsigned mode = 0644;
    if (exists) {
        auto read = fsutil::read_text_file(path, 1u << 20);
        if (!read) {
            warnings.push_back("无法读取 shell 配置: " + path);
            return false;
        }
        content = *read;
#ifndef _WIN32
        struct stat sttb {};
        if (::stat(path.c_str(), &sttb) == 0) mode = static_cast<unsigned>(sttb.st_mode & 0777);
#endif
    }
    const std::string begin = "# >>> keybox ssh takeover >>>";
    const std::string end = "# <<< keybox ssh takeover <<<";
    std::string out;
    bool in_block = false;
    bool found = false;
    std::istringstream in(content);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line == begin) {
            in_block = true;
            found = true;
            continue;
        }
        if (in_block) {
            if (line == end) in_block = false;
            continue;
        }
        out += line;
        out += "\n";
    }
    if (!out.empty() && out.back() != '\n') out += "\n";
    if (!out.empty() && out.size() >= 2 && out.compare(out.size() - 2, 2, "\n\n") != 0) out += "\n";
    out += block;
    if (content == out && found) return false;
    auto ws = fsutil::write_secure_file(path, out, mode, true);
    if (ws != fsutil::WriteStatus::Ok) {
        warnings.push_back("无法写入 shell 配置: " + path);
        return false;
    }
    return true;
}

void strip_rc_block_from_file(const std::string& path, std::vector<std::string>& warnings) {
    std::error_code ec;
    auto st = fs::symlink_status(path, ec);
    if (ec || st.type() != fs::file_type::regular) return;
    auto read = fsutil::read_text_file(path, 1u << 20);
    if (!read) return;
    const std::string begin = "# >>> keybox ssh takeover >>>";
    const std::string end = "# <<< keybox ssh takeover <<<";
    std::istringstream in(*read);
    std::string line;
    std::string out;
    bool in_block = false;
    bool found = false;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line == begin) {
            in_block = true;
            found = true;
            continue;
        }
        if (in_block) {
            if (line == end) in_block = false;
            continue;
        }
        out += line;
        out += "\n";
    }
    if (!found) return;
    unsigned mode = 0644;
#ifndef _WIN32
    struct stat sttb {};
    if (::stat(path.c_str(), &sttb) == 0) mode = static_cast<unsigned>(sttb.st_mode & 0777);
#endif
    auto ws = fsutil::write_secure_file(path, out, mode, true);
    if (ws != fsutil::WriteStatus::Ok) warnings.push_back("无法更新 shell 配置: " + path);
}

ShellIntegration install_shell_integration(const std::string& ssh_dir, const std::string& runtime,
                                           const std::string& exe) {
    ShellIntegration si;
    si.home_dir = takeover_home_for_ssh_dir(ssh_dir);
    si.bin_dir = (fs::path(si.home_dir) / ".keybox" / "bin").string();
    si.shim_path = (fs::path(si.bin_dir) / "ssh").string();
    si.askpass_path = (fs::path(si.bin_dir) / "keybox-askpass").string();
    si.state_path = (fs::path(runtime) / "hosts.json").string();
    std::string err;
    if (!fsutil::ensure_private_dir(si.bin_dir, err)) {
        si.warnings.push_back("无法创建接管命令目录: " + err);
        return si;
    }
    si.real_ssh = find_real_ssh(si.bin_dir);
    std::string shim = "#!/bin/sh\n"
                       "# keybox-managed\n"
                       "export KEYBOX_TAKEOVER_SOCKET_DIR=" + shell_single_quote(runtime) + "\n"
                       "export KEYBOX_TAKEOVER_STATE=" + shell_single_quote(si.state_path) + "\n"
                       "export KEYBOX_TAKEOVER_ASKPASS=" + shell_single_quote(si.askpass_path) + "\n"
                       "exec " + shell_single_quote(exe) + " --ssh-shim " + shell_single_quote(si.real_ssh) + " \"$@\"\n";
    if (fsutil::write_secure_file(si.shim_path, shim, 0755, true) != fsutil::WriteStatus::Ok) {
        si.warnings.push_back("无法写入 ssh 包装脚本: " + si.shim_path);
    }
    std::string askpass = "#!/bin/sh\n"
                          "# keybox-managed\n"
                          "exec " + shell_single_quote(exe) + " --ssh-askpass \"$@\"\n";
    if (fsutil::write_secure_file(si.askpass_path, askpass, 0755, true) != fsutil::WriteStatus::Ok) {
        si.warnings.push_back("无法写入 askpass 助手: " + si.askpass_path);
    }
    si.rc_path = choose_rc_path(si.home_dir);
    std::string block = "# >>> keybox ssh takeover >>>\n"
                        "case \":$PATH:\" in\n"
                        "  *\":" + si.bin_dir + ":\"*) ;;\n"
                        "  *) export PATH=" + shell_single_quote(si.bin_dir) + ":\"$PATH\" ;;\n"
                        "esac\n"
                        "# <<< keybox ssh takeover <<<\n";
    replace_rc_block(si.rc_path, block, si.warnings);
    return si;
}

void remove_shell_integration(const std::string& ssh_dir, std::vector<std::string>& warnings) {
    const std::string home = takeover_home_for_ssh_dir(ssh_dir);
    for (const char* name : {".zshrc", ".bashrc", ".bash_profile", ".profile"}) {
        strip_rc_block_from_file((fs::path(home) / name).string(), warnings);
    }
    std::string bin_dir = (fs::path(home) / ".keybox" / "bin").string();
    fsutil::remove_regular_file((fs::path(bin_dir) / "ssh").string());
    fsutil::remove_regular_file((fs::path(bin_dir) / "keybox-askpass").string());
}

struct SshDestination {
    std::string host;
    std::string user;
    int port = 0;
    bool has_user = false;
    bool has_port = false;
};

SshDestination parse_ssh_destination(const std::vector<std::string>& args) {
    SshDestination out;
    std::string dest;
    bool options_done = false;
    auto needs_arg = [](const std::string& opt) {
        static const std::set<std::string> with_arg = {"-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i",
                                                       "-J", "-L", "-l", "-m", "-O", "-o", "-Q", "-R", "-S",
                                                       "-W", "-w"};
        return with_arg.count(opt) > 0;
    };
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        if (options_done) {
            dest = a;
            break;
        }
        if (a == "--") {
            options_done = true;
            continue;
        }
        if (a.empty() || a[0] != '-' || a == "-") {
            dest = a;
            break;
        }
        if (a == "-l" && i + 1 < args.size()) {
            out.user = args[++i];
            out.has_user = true;
            continue;
        }
        if (a.rfind("-l", 0) == 0 && a.size() > 2) {
            out.user = a.substr(2);
            out.has_user = true;
            continue;
        }
        if (a == "-p" && i + 1 < args.size()) {
            try {
                out.port = std::stoi(args[++i]);
                out.has_port = out.port > 0;
            } catch (...) {
            }
            continue;
        }
        if (a.rfind("-p", 0) == 0 && a.size() > 2) {
            try {
                out.port = std::stoi(a.substr(2));
                out.has_port = out.port > 0;
            } catch (...) {
            }
            continue;
        }
        if (needs_arg(a)) {
            if (i + 1 < args.size()) ++i;
            continue;
        }
        if (a == "-4" || a == "-6" || a == "-A" || a == "-a" || a == "-C" || a == "-f" || a == "-G" ||
            a == "-g" || a == "-K" || a == "-k" || a == "-M" || a == "-N" || a == "-n" || a == "-q" ||
            a == "-s" || a == "-T" || a == "-t" || a == "-V" || a == "-v" || a == "-X" || a == "-x" ||
            a == "-Y" || a == "-y") {
            continue;
        }
        // Combined short flags (e.g. -vvv, -Nnt) or unknown option without a separate argument.
        continue;
    }
    if (dest.empty()) return out;
    std::string h = dest;
    if (h.rfind("ssh://", 0) == 0) {
        h = h.substr(6);
        size_t slash = h.find('/');
        if (slash != std::string::npos) h = h.substr(0, slash);
        size_t at = h.rfind('@');
        if (at != std::string::npos) {
            out.user = h.substr(0, at);
            out.has_user = true;
            h = h.substr(at + 1);
        }
        if (!h.empty() && h[0] != '[') {
            size_t colon = h.rfind(':');
            if (colon != std::string::npos) {
                try {
                    int p = std::stoi(h.substr(colon + 1));
                    if (p > 0) {
                        out.port = p;
                        out.has_port = true;
                    }
                    h = h.substr(0, colon);
                } catch (...) {
                }
            }
        } else {
            size_t close = h.find(']');
            if (close != std::string::npos && close + 1 < h.size() && h[close + 1] == ':') {
                try {
                    int p = std::stoi(h.substr(close + 2));
                    if (p > 0) {
                        out.port = p;
                        out.has_port = true;
                    }
                    h = h.substr(1, close - 1);
                } catch (...) {
                }
            }
        }
    } else {
        size_t at = h.rfind('@');
        if (at != std::string::npos) {
            out.user = h.substr(0, at);
            out.has_user = true;
            h = h.substr(at + 1);
        }
    }
    out.host = h;
    return out;
}

std::string lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

#endif // !_WIN32

} // namespace

std::string runtime_dir(const std::string& data_dir) {
#ifdef _WIN32
    (void)data_dir;
    return {};
#else
    std::string normalized = fs::path(data_dir).lexically_normal().string();
    std::string hash = crypto::hex_encode(crypto::sha256(normalized)).substr(0, 8);
    return "/tmp/keybox-" + std::to_string(static_cast<unsigned long>(::getuid())) + "-" + hash;
#endif
}

std::string agent_socket_path(const std::string& runtime, int64_t host_id) {
    std::string name = "a" + std::to_string(host_id) + ".sock";
    if (runtime.empty()) return name;
    return (fs::path(runtime) / name).string();
}

std::string askpass_socket_path(const std::string& runtime) {
    if (runtime.empty()) return "askpass.sock";
    return (fs::path(runtime) / "askpass.sock").string();
}

std::string executable_path() {
#ifdef _WIN32
    return {};
#elif defined(__APPLE__)
    uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    std::string buf(size + 1, '\0');
    if (_NSGetExecutablePath(buf.data(), &size) != 0) return {};
    buf.resize(std::strlen(buf.c_str()));
    char resolved[PATH_MAX];
    if (::realpath(buf.c_str(), resolved)) return std::string(resolved);
    return buf;
#else
    char buf[4096];
    ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return std::string(buf);
#endif
}

int run_shim_mode(int argc, char** argv) {
#ifdef _WIN32
    (void)argc;
    (void)argv;
    return 127;
#else
    if (argc < 3) {
        std::fprintf(stderr, "keybox --ssh-shim 缺少真实 ssh 路径\n");
        return 2;
    }
    const std::string real_ssh = argv[2];
    std::vector<std::string> args;
    for (int i = 3; i < argc; ++i) args.emplace_back(argv[i]);

    const char* state_env = std::getenv("KEYBOX_TAKEOVER_STATE");
    const char* askpass_env = std::getenv("KEYBOX_TAKEOVER_ASKPASS");
    if (state_env && *state_env && askpass_env && *askpass_env) {
        auto raw = fsutil::read_text_file(state_env, 1u << 20);
        if (raw) {
            try {
                json state = json::parse(*raw);
                SshDestination dest = parse_ssh_destination(args);
                std::string want_host = lower_copy(dest.host);
                std::string want_name = lower_copy(dest.user.empty() ? dest.host : dest.user + "@" + dest.host);
                if (state.contains("hosts") && state["hosts"].is_array() && !dest.host.empty()) {
                    const json* match = nullptr;
                    for (const auto& h : state["hosts"]) {
                        if (!h.is_object()) continue;
                        std::string alias = lower_copy(h.value("alias", ""));
                        std::string name = lower_copy(h.value("name", ""));
                        std::string hostname = lower_copy(h.value("hostname", ""));
                        int port = h.value("port", 22);
                        std::string username = h.value("username", "");
                        if (!dest.user.empty() && !username.empty() && username != dest.user) continue;
                        if (dest.has_port && port != dest.port) continue;
                        if (alias == want_host || name == want_host || alias == want_name || name == want_name) {
                            match = &h;
                            break;
                        }
                        if (hostname == want_host) match = &h;
                    }
                    if (match && match->value("auth_type", "") == "password") {
                        ::setenv("KEYBOX_ASKPASS_HOST_ID", std::to_string((*match).value("id", (int64_t)0)).c_str(), 1);
                        ::setenv("KEYBOX_ASKPASS_TARGET", (*match).value("alias", "").c_str(), 1);
                        ::setenv("SSH_ASKPASS", askpass_env, 1);
                        ::setenv("SSH_ASKPASS_REQUIRE", "force", 1);
                    }
                }
            } catch (...) {
            }
        }
    }
    std::vector<char*> exec_argv;
    exec_argv.push_back(const_cast<char*>(real_ssh.c_str()));
    for (auto& a : args) exec_argv.push_back(const_cast<char*>(a.c_str()));
    exec_argv.push_back(nullptr);
    ::execv(real_ssh.c_str(), exec_argv.data());
    std::fprintf(stderr, "keybox: 无法启动 ssh (%s): %s\n", real_ssh.c_str(), std::strerror(errno));
    return 127;
#endif
}

int run_askpass_mode(int argc, char** argv) {
#ifdef _WIN32
    (void)argc;
    (void)argv;
    return 1;
#else
    std::string prompt;
    if (argc > 2) {
        prompt = argv[2];
    } else {
        char buf[4096];
        size_t n = std::fread(buf, 1, sizeof(buf) - 1, stdin);
        buf[n] = '\0';
        prompt = buf;
        while (!prompt.empty() && (prompt.back() == '\n' || prompt.back() == '\r')) prompt.pop_back();
    }
    const char* host_id_raw = std::getenv("KEYBOX_ASKPASS_HOST_ID");
    const char* socket_dir_env = std::getenv("KEYBOX_TAKEOVER_SOCKET_DIR");
    const char* target_env = std::getenv("KEYBOX_ASKPASS_TARGET");
    if (!host_id_raw || !*host_id_raw || !socket_dir_env || !*socket_dir_env) {
        std::fprintf(stderr, "Keybox askpass 缺少接管运行时环境\n");
        return 1;
    }
    int64_t host_id = 0;
    try {
        host_id = std::stoll(host_id_raw);
    } catch (...) {
        return 1;
    }
    const std::string socket_path = askpass_socket_path(socket_dir_env);
    int fd = connect_unix_socket(socket_path, 10000);
    if (fd < 0) {
        std::fprintf(stderr, "Keybox askpass 无法连接到本地服务\n");
        return 1;
    }
    json req;
    req["host_id"] = host_id;
    req["target"] = target_env ? target_env : "";
    req["prompt"] = prompt;
    std::string line = req.dump() + "\n";
    if (!send_all(fd, line.data(), line.size())) {
        ::close(fd);
        return 1;
    }
    timeval tv{};
    tv.tv_sec = kApprovalTimeoutSeconds + 30;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    std::string resp;
    char buf[1024];
    while (resp.size() < kMaxAskpassLine) {
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n == 0) break;
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        resp.append(buf, static_cast<size_t>(n));
        if (resp.find('\n') != std::string::npos) break;
    }
    ::close(fd);
    bool ok = false;
    std::string secret;
    std::string err;
    try {
        json parsed = json::parse(resp);
        ok = parsed.value("ok", false);
        if (ok) secret = parsed.value("secret", "");
        else err = parsed.value("error", "denied");
    } catch (...) {
        err = "bad_response";
    }
    if (!ok) {
        std::fprintf(stderr, "Keybox askpass: %s\n", err.empty() ? "denied" : err.c_str());
        return 1;
    }
    secret.push_back('\n');
    size_t off = 0;
    while (off < secret.size()) {
        ssize_t n = ::write(STDOUT_FILENO, secret.data() + off, secret.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        off += static_cast<size_t>(n);
    }
    crypto::secure_zero(secret);
    return 0;
#endif
}

namespace {
#ifdef _WIN32
// Windows stubs keep the rest of the app compilable; system ssh takeover is POSIX-only.
#endif
} // namespace

} // namespace keybox::sshtakeover

namespace keybox {
using namespace sshtakeover;

struct SshTakeoverManager::Impl {
    Service& service;
    std::string runtime;
    mutable std::mutex mu;
    bool stopping = false;
    bool listeners_started = false;

    struct Pending {
        std::string id;
        int64_t host_id = 0;
        std::string host_name;
        std::string hostname;
        std::string username;
        int port = 22;
        std::string auth_type = "key";
        std::string auth_label;
        std::string key_name;
        std::string key_fingerprint;
        std::string action;
        std::string session_key;
        std::string session_label;
        std::string process_name;
        int peer_pid = 0;
        int64_t created_at = 0;
        int64_t expires_at = 0;
        std::chrono::steady_clock::time_point deadline;
        std::string status = "pending"; // pending | approved | denied | timeout | cancelled
        std::condition_variable cv;
    };
    std::map<std::string, std::shared_ptr<Pending>> pending;
    std::map<std::string, int64_t> approved; // "host_id|session_key" -> approved_at

#ifndef _WIN32
    struct Listener {
        int64_t host_id = 0;
        bool askpass = false;
        std::string path;
        int fd = -1;
        std::atomic<bool> stop{false};
        std::thread thread;
    };
    std::map<int64_t, std::unique_ptr<Listener>> agent_listeners;
    std::unique_ptr<Listener> askpass_listener;
    std::set<int> client_fds;
    std::condition_variable handlers_cv;
#endif

    explicit Impl(Service& svc) : service(svc), runtime(sshtakeover::runtime_dir(svc.data_dir())) {}
    ~Impl() {
        {
            std::lock_guard<std::mutex> lk(mu);
            stopping = true;
            cancel_pending_locked("cancelled");
            approved.clear();
        }
#ifndef _WIN32
        stop_all_listeners();
#endif
    }

    void audit_best_effort(const std::string& action, const std::string& type, std::optional<int64_t> id,
                           const std::string& subject, const std::string& detail) {
        try {
            service.record_audit(action, type, id, subject, detail);
        } catch (...) {
        }
    }

    void cancel_pending_locked(const std::string& status) {
        for (auto& kv : pending) {
            if (kv.second && kv.second->status == "pending") {
                kv.second->status = status;
                kv.second->cv.notify_all();
            }
        }
        pending.clear();
    }

    // Returns an approval-granted result or throws when denied / timed out / UI locked / stopping.
    void require_approval(const SshTakeoverHostInfo& info, const std::string& auth_kind, const std::string& action,
                          int peer_pid) {
#ifdef _WIN32
        (void)info;
        (void)auth_kind;
        (void)action;
        (void)peer_pid;
        throw Error("not_supported", "系统 ssh 接管仅支持 macOS / Linux", 400);
#else
        const std::string policy = service.effective_ssh_takeover_policy(info.id);
        if (policy == "allow") return;
        if (policy == "deny") {
            audit_best_effort("ssh_takeover.policy_denied", "host", info.id, info.name,
                              "安全策略禁止系统 ssh 接管：" + action);
            throw Error("policy_denied", "安全策略禁止系统 ssh 接管主机「" + info.name + "」", 403);
        }
        SessionIdentity session = session_for_peer(peer_pid);
        const std::string cache_key = std::to_string(info.id) + "|" + session.key;
        const bool ui_locked = service.is_ui_locked();
        std::shared_ptr<Pending> item;
        std::string item_id;
        {
            std::lock_guard<std::mutex> lk(mu);
            if (approved.count(cache_key) > 0) return;
            if (stopping) throw Error("server_stopping", "Keybox 服务正在停止", 503);
            if (ui_locked) {
                app_attention::request_focus();
                throw Error("ui_locked", "Keybox 主界面已锁定，无法确认新的系统 ssh 接管请求", 423);
            }
            for (auto& kv : pending) {
                auto& p = kv.second;
                if (p && p->status == "pending" && p->host_id == info.id && p->session_key == session.key) {
                    item = p;
                    break;
                }
            }
            if (!item) {
                if (pending.size() >= kMaxPendingApprovals) {
                    throw Error("too_many_requests", "待确认的系统 ssh 接管请求过多", 429);
                }
                item = std::make_shared<Pending>();
                item->id = "sst_" + crypto::random_hex(8);
                item->host_id = info.id;
                item->host_name = info.name;
                item->hostname = info.hostname;
                item->port = info.port;
                item->username = info.username;
                item->auth_type = auth_kind;
                item->auth_label = auth_kind == "password" ? "密码认证" : "密钥认证";
                item->key_name = info.key_name;
                item->key_fingerprint = info.key_fingerprint;
                item->action = action;
                item->session_key = session.key;
                item->session_label = session.label;
                item->process_name = proc_name_of(peer_pid);
                item->peer_pid = peer_pid;
                item->created_at = now_seconds();
                item->expires_at = item->created_at + kApprovalTimeoutSeconds;
                item->deadline = std::chrono::steady_clock::now() + std::chrono::seconds(kApprovalTimeoutSeconds);
                pending[item->id] = item;
                item_id = item->id;
            }
        }

        if (!item_id.empty()) app_attention::request_focus();

        std::unique_lock<std::mutex> lk(mu);
        const bool done = item->cv.wait_until(lk, item->deadline, [&] { return item->status != "pending"; });
        if (!done && item->status == "pending") item->status = "timeout";
        const std::string status = item->status;
        if (!item_id.empty()) {
            auto it = pending.find(item_id);
            if (it != pending.end() && it->second == item) pending.erase(it);
        }
        if (status == "approved") {
            approved[cache_key] = now_seconds();
            if (approved.size() > 4096) {
                size_t remove_count = approved.size() - 2048;
                auto it = approved.begin();
                while (it != approved.end() && remove_count > 0) {
                    it = approved.erase(it);
                    --remove_count;
                }
            }
            lk.unlock();
            return;
        }
        const std::string host_name = item->host_name;
        const std::string action_text = item->action;
        lk.unlock();
        if (status == "denied") {
            audit_best_effort("ssh_takeover.denied", "host", info.id, host_name, "用户拒绝" + action_text);
            throw Error("user_denied", "用户拒绝系统 ssh 接管请求", 403);
        }
        if (status == "timeout") {
            audit_best_effort("ssh_takeover.timeout", "host", info.id, host_name, action_text + "等待确认超时");
            throw Error("approval_timeout", "等待用户确认系统 ssh 接管请求超时", 408);
        }
        throw Error("approval_cancelled", "系统 ssh 接管请求已取消", 503);
#endif
    }

#ifndef _WIN32
    void handle_agent_connection(int fd, int64_t host_id) {
        const int peer_pid = peer_pid_of(fd);
        for (int i = 0; i < 64; ++i) {
            std::string message;
            if (!read_agent_message(fd, message) || message.empty()) return;
            const uint8_t type = static_cast<uint8_t>(message[0]);
            if (type == kAgentRequestIdentities) {
                auto info = service.ssh_takeover_host_info(host_id);
                if (!info || info->auth_type != "key" || !info->has_key) {
                    if (!send_agent_failure(fd)) return;
                    continue;
                }
                WireWriter w;
                w.u8(kAgentIdentitiesAnswer);
                w.u32(1);
                w.str(info->public_blob);
                w.str(info->key_name + " (" + info->username + "@" + info->hostname + ")");
                if (!send_agent_message(fd, w.buf)) return;
                continue;
            }
            if (type == kAgentSignRequest) {
                WireReader r(std::string_view(message).substr(1));
                std::string key_blob;
                std::string data;
                uint32_t flags = 0;
                if (!r.str(key_blob) || !r.str(data) || !r.u32(flags)) {
                    if (!send_agent_failure(fd)) return;
                    continue;
                }
                auto info = service.ssh_takeover_host_info(host_id);
                if (!info || info->auth_type != "key" || !info->has_key ||
                    !crypto::constant_time_equal(info->public_blob, key_blob)) {
                    if (!send_agent_failure(fd)) return;
                    continue;
                }
                try {
                    require_approval(*info, "key", "公钥签名认证", peer_pid);
                    std::string sig = service.ssh_takeover_sign(host_id, key_blob, data, flags);
                    WireWriter w;
                    w.u8(kAgentSignResponse);
                    w.str(sig);
                    if (!send_agent_message(fd, w.buf)) return;
                } catch (const Error& e) {
                    audit_best_effort("ssh_takeover.sign_failed", "host", host_id, info->name,
                                      std::string("系统 ssh 签名失败: ") + e.code);
                    if (!send_agent_failure(fd)) return;
                } catch (...) {
                    if (!send_agent_failure(fd)) return;
                }
                continue;
            }
            if (type == kAgentExtension) {
                WireReader er(std::string_view(message).substr(1));
                std::string ext;
                if (er.str(ext) && ext == "session-bind@openssh.com") {
                    WireWriter w;
                    w.u8(6); // SSH_AGENT_SUCCESS
                    if (!send_agent_message(fd, w.buf)) return;
                    continue;
                }
                if (!send_agent_failure(fd)) return;
                continue;
            }
            if (!send_agent_failure(fd)) return;
        }
    }

    void handle_askpass_connection(int fd) {
        const int peer_pid = peer_pid_of(fd);
        if (peer_pid <= 0) {
            const std::string resp = "{\"ok\":false,\"error\":\"forbidden_peer\"}\n";
            send_all(fd, resp.data(), resp.size());
            return;
        }
        std::string line;
        char buf[1024];
        while (line.size() < kMaxAskpassLine) {
            ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
            if (n == 0) break;
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            line.append(buf, static_cast<size_t>(n));
            if (line.find('\n') != std::string::npos) break;
        }
        auto send_fail = [&](const std::string& code) {
            json resp = {{"ok", false}, {"error", code}};
            std::string text = resp.dump() + "\n";
            send_all(fd, text.data(), text.size());
        };
        json req;
        try {
            req = json::parse(line);
        } catch (...) {
            send_fail("invalid_request");
            return;
        }
        if (!req.is_object() || !req.contains("host_id") || !req["host_id"].is_number_integer()) {
            send_fail("invalid_request");
            return;
        }
        const int64_t host_id = req["host_id"].get<int64_t>();
        const std::string prompt = req.value("prompt", "");
        auto info = service.ssh_takeover_host_info(host_id);
        if (!info) {
            send_fail("vault_locked_or_host_missing");
            return;
        }
        if (info->auth_type != "password") {
            send_fail("not_password_auth");
            return;
        }
        if (!is_password_prompt(prompt)) {
            send_fail("unsupported_prompt");
            return;
        }
        try {
            require_approval(*info, "password", "获取登录密码", peer_pid);
            std::string password = service.ssh_takeover_password(host_id);
            struct ZeroGuard {
                std::string& s;
                ~ZeroGuard() { crypto::secure_zero(s); }
            } pw_guard{password};
            audit_best_effort("ssh_takeover.password", "host", host_id, info->name,
                              "系统 ssh 通过 askpass 获取主机登录密码（" + info->username + "@" + info->hostname + "）");
            std::string text = "{\"ok\":true,\"secret\":\"";
            append_json_escaped(text, password);
            text += "\"}\n";
            ZeroGuard resp_guard{text};
            send_all(fd, text.data(), text.size());
        } catch (const Error& e) {
            send_fail(e.code);
        } catch (...) {
            send_fail("internal_error");
        }
    }

    void spawn_connection(int cfd, int64_t host_id, bool askpass) {
        {
            std::lock_guard<std::mutex> lk(mu);
            if (stopping) {
                ::close(cfd);
                return;
            }
            client_fds.insert(cfd);
        }
        std::thread([this, cfd, host_id, askpass] {
            configure_client_socket(cfd);
            if (askpass) handle_askpass_connection(cfd);
            else handle_agent_connection(cfd, host_id);
            {
                std::lock_guard<std::mutex> lk(mu);
                client_fds.erase(cfd);
            }
            ::close(cfd);
            handlers_cv.notify_all();
        }).detach();
    }

    bool start_agent_listener(int64_t host_id, std::string& error) {
        std::lock_guard<std::mutex> lk(mu);
        if (stopping) {
            error = "服务正在停止";
            return false;
        }
        if (agent_listeners.count(host_id)) return true;
        auto l = std::make_unique<Listener>();
        l->host_id = host_id;
        l->path = sshtakeover::agent_socket_path(runtime, host_id);
        l->fd = make_unix_listener(l->path, error);
        if (l->fd < 0) return false;
        Listener* raw = l.get();
        raw->thread = std::thread([this, raw] {
            while (!raw->stop.load()) {
                struct pollfd pfd {};
                pfd.fd = raw->fd;
                pfd.events = POLLIN;
                int r = ::poll(&pfd, 1, 200);
                if (r <= 0) continue;
                if (!(pfd.revents & POLLIN)) {
                    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) break;
                    continue;
                }
                int cfd = ::accept(raw->fd, nullptr, nullptr);
                if (cfd < 0) continue;
                spawn_connection(cfd, raw->host_id, false);
            }
        });
        agent_listeners[host_id] = std::move(l);
        return true;
    }

    bool start_askpass_listener(std::string& error) {
        std::lock_guard<std::mutex> lk(mu);
        if (stopping) {
            error = "服务正在停止";
            return false;
        }
        if (askpass_listener) return true;
        auto l = std::make_unique<Listener>();
        l->askpass = true;
        l->path = sshtakeover::askpass_socket_path(runtime);
        l->fd = make_unix_listener(l->path, error);
        if (l->fd < 0) return false;
        Listener* raw = l.get();
        raw->thread = std::thread([this, raw] {
            while (!raw->stop.load()) {
                struct pollfd pfd {};
                pfd.fd = raw->fd;
                pfd.events = POLLIN;
                int r = ::poll(&pfd, 1, 200);
                if (r <= 0) continue;
                if (!(pfd.revents & POLLIN)) {
                    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) break;
                    continue;
                }
                int cfd = ::accept(raw->fd, nullptr, nullptr);
                if (cfd < 0) continue;
                spawn_connection(cfd, 0, true);
            }
        });
        askpass_listener = std::move(l);
        return true;
    }

    static void stop_listener(std::unique_ptr<Listener>& l) {
        if (!l) return;
        l->stop.store(true);
        if (l->thread.joinable()) l->thread.join();
        if (l->fd >= 0) ::close(l->fd);
        if (!l->path.empty()) ::unlink(l->path.c_str());
        l.reset();
    }

    void wake_client_handlers() {
        std::lock_guard<std::mutex> lk(mu);
        for (int fd : client_fds) ::shutdown(fd, SHUT_RDWR);
    }

    void wait_client_handlers() {
        std::unique_lock<std::mutex> lk(mu);
        handlers_cv.wait_for(lk, std::chrono::seconds(3), [this] { return client_fds.empty(); });
    }

    void stop_all_listeners() {
        std::vector<std::unique_ptr<Listener>> to_stop;
        {
            std::lock_guard<std::mutex> lk(mu);
            for (auto& kv : agent_listeners) to_stop.push_back(std::move(kv.second));
            agent_listeners.clear();
            if (askpass_listener) to_stop.push_back(std::move(askpass_listener));
        }
        for (auto& l : to_stop) stop_listener(l);
        wake_client_handlers();
        wait_client_handlers();
    }

    void stop_stale_agent_listeners(const std::set<int64_t>& keep) {
        std::vector<std::unique_ptr<Listener>> to_stop;
        {
            std::lock_guard<std::mutex> lk(mu);
            for (auto it = agent_listeners.begin(); it != agent_listeners.end();) {
                if (keep.count(it->first) == 0) {
                    to_stop.push_back(std::move(it->second));
                    it = agent_listeners.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (auto& l : to_stop) stop_listener(l);
    }
#endif
};

SshTakeoverManager::SshTakeoverManager(Service& service) : impl_(std::make_unique<Impl>(service)) {}
SshTakeoverManager::~SshTakeoverManager() { shutdown(); }

namespace {

std::string status_home_dir(const Service& service) {
    return takeover_home_for_ssh_dir(service.ssh_dir());
}

} // namespace

json SshTakeoverManager::status() {
    const bool enabled = impl_->service.ssh_takeover_enabled();
    const std::string home = status_home_dir(impl_->service);
    const std::string bin_dir = (fs::path(home) / ".keybox" / "bin").string();
    json out;
    out["enabled"] = enabled;
    out["runtime_dir"] = impl_->runtime;
    out["socket_dir"] = impl_->runtime;
    out["askpass_socket"] = sshtakeover::askpass_socket_path(impl_->runtime);
    out["home_dir"] = home;
    out["bin_dir"] = bin_dir;
    out["shim_path"] = (fs::path(bin_dir) / "ssh").string();
    out["askpass_path"] = (fs::path(bin_dir) / "keybox-askpass").string();
    out["state_path"] = (fs::path(impl_->runtime) / "hosts.json").string();
    out["shell_integration_installed"] = fsutil::is_regular_file((fs::path(bin_dir) / "ssh").string()) &&
                                         fsutil::is_regular_file((fs::path(bin_dir) / "keybox-askpass").string());
    out["pending_requests"] = pending_count();
    out["now"] = now_seconds();
    return out;
}

namespace {

json build_state_json(const json& hosts, const json& entries) {
    std::map<int64_t, std::string> alias_by_id;
    if (entries.is_array()) {
        for (const auto& e : entries) {
            if (!e.is_object()) continue;
            alias_by_id[e.value("host_id", (int64_t)0)] = e.value("alias", "");
        }
    }
    json out_hosts = json::array();
    if (hosts.is_array()) {
        for (const auto& h : hosts) {
            if (!h.is_object()) continue;
            const int64_t id = h.value("id", (int64_t)0);
            if (id <= 0) continue;
            json item;
            item["id"] = id;
            item["alias"] = alias_by_id.count(id) ? alias_by_id[id] : h.value("name", "");
            item["name"] = h.value("name", "");
            item["hostname"] = h.value("hostname", "");
            item["port"] = h.value("port", 22);
            item["username"] = h.value("username", "");
            item["auth_type"] = h.value("auth_type", "key");
            out_hosts.push_back(std::move(item));
        }
    }
    return json{{"hosts", out_hosts}};
}

} // namespace

json SshTakeoverManager::enable() {
#ifdef _WIN32
    throw Error("not_supported", "系统 ssh 接管仅支持 macOS / Linux", 400);
#else
    std::string err;
    if (!ensure_runtime_dir(impl_->runtime, err)) throw Error("io_error", err, 500);
    std::vector<std::string> warnings;
    std::vector<std::string> removed;
    json applied = impl_->service.ssh_takeover_apply(true, impl_->runtime, warnings, removed);
    if (applied.contains("warnings") && applied["warnings"].is_array()) {
        for (const auto& w : applied["warnings"]) warnings.push_back(w.get<std::string>());
    }
    // Rebuild state/runtime pieces using fresh host + config binding entries.
    json hosts_res;
    try {
        hosts_res = impl_->service.list_hosts(true);
    } catch (...) {
        hosts_res = json{{"hosts", json::array()}};
    }
    json entries = applied.value("entries", json::array());
    json state = build_state_json(hosts_res.value("hosts", json::array()), entries);
    fsutil::write_secure_file((fs::path(impl_->runtime) / "hosts.json").string(), state.dump(), 0600, true);

    ShellIntegration si = install_shell_integration(impl_->service.ssh_dir(), impl_->runtime,
                                                    sshtakeover::executable_path());
    for (const auto& w : si.warnings) warnings.push_back(w);

    std::set<int64_t> key_host_ids;
    for (const auto& item : state["hosts"]) {
        if (item.value("auth_type", "key") != "password") key_host_ids.insert(item.value("id", (int64_t)0));
    }
    for (int64_t id : key_host_ids) {
        std::string lerr;
        if (!impl_->start_agent_listener(id, lerr) && !lerr.empty()) warnings.push_back(lerr);
    }
    {
        std::string lerr;
        if (!impl_->start_askpass_listener(lerr) && !lerr.empty()) warnings.push_back(lerr);
    }
    impl_->listeners_started = true;

    json out;
    out["config"] = applied;
    out["warnings"] = warnings;
    out["removed_paths"] = removed;
    out["status"] = status();
    return out;
#endif
}

json SshTakeoverManager::disable() {
#ifdef _WIN32
    throw Error("not_supported", "系统 ssh 接管仅支持 macOS / Linux", 400);
#else
    std::vector<std::string> warnings;
    std::vector<std::string> removed;
    json applied;
    try {
        applied = impl_->service.ssh_takeover_apply(false, impl_->runtime, warnings, removed);
    } catch (const Error&) {
        throw;
    }
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        impl_->cancel_pending_locked("cancelled");
        impl_->approved.clear();
    }
    impl_->stop_all_listeners();
    impl_->listeners_started = false;
    fsutil::remove_regular_file((fs::path(impl_->runtime) / "hosts.json").string());
    remove_shell_integration(impl_->service.ssh_dir(), warnings);
    json out;
    out["config"] = applied;
    out["warnings"] = warnings;
    out["status"] = status();
    return out;
#endif
}

void SshTakeoverManager::sync_bindings() {
#ifndef _WIN32
    if (!impl_->service.ssh_takeover_enabled()) return;
    json hosts_res;
    try {
        hosts_res = impl_->service.list_hosts(true);
    } catch (const Error&) {
        return; // vault locked or UI locked; reconcile on next unlock/sync
    }
    std::string err;
    if (!ensure_runtime_dir(impl_->runtime, err)) return;
    json rebound;
    try {
        rebound = impl_->service.ssh_takeover_rebind(impl_->runtime);
    } catch (const Error&) {
        return;
    }
    json entries = rebound.value("entries", json::array());
    json state = build_state_json(hosts_res.value("hosts", json::array()), entries);
    fsutil::write_secure_file((fs::path(impl_->runtime) / "hosts.json").string(), state.dump(), 0600, true);
    std::set<int64_t> key_host_ids;
    for (const auto& item : state["hosts"]) {
        if (item.value("auth_type", "key") != "password") key_host_ids.insert(item.value("id", (int64_t)0));
    }
    impl_->stop_stale_agent_listeners(key_host_ids);
    for (int64_t id : key_host_ids) {
        std::string lerr;
        impl_->start_agent_listener(id, lerr);
    }
    std::string lerr;
    impl_->start_askpass_listener(lerr);
    impl_->listeners_started = true;
#endif
}

void SshTakeoverManager::on_vault_locked() {
    std::lock_guard<std::mutex> lk(impl_->mu);
    impl_->cancel_pending_locked("cancelled");
    impl_->approved.clear();
}

void SshTakeoverManager::on_ui_locked() {
    std::lock_guard<std::mutex> lk(impl_->mu);
    impl_->cancel_pending_locked("cancelled");
}

void SshTakeoverManager::shutdown() {
    if (!impl_) return;
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        impl_->stopping = true;
        impl_->cancel_pending_locked("cancelled");
        impl_->approved.clear();
    }
#ifndef _WIN32
    impl_->stop_all_listeners();
#endif
}

json SshTakeoverManager::list_pending_requests() {
    std::lock_guard<std::mutex> lk(impl_->mu);
    const auto now = std::chrono::steady_clock::now();
    for (auto it = impl_->pending.begin(); it != impl_->pending.end();) {
        auto& p = it->second;
        if (p && p->status == "pending" && now >= p->deadline) {
            p->status = "timeout";
            p->cv.notify_all();
            it = impl_->pending.erase(it);
        } else {
            ++it;
        }
    }
    json arr = json::array();
    for (const auto& kv : impl_->pending) {
        const auto& p = kv.second;
        if (!p || p->status != "pending") continue;
        arr.push_back({{"id", p->id},
                       {"host_id", p->host_id},
                       {"host_name", p->host_name},
                       {"hostname", p->hostname},
                       {"port", p->port},
                       {"username", p->username},
                       {"auth_type", p->auth_type},
                       {"auth_label", p->auth_label},
                       {"key_name", p->key_name},
                       {"key_fingerprint", p->key_fingerprint},
                       {"action", p->action},
                       {"session_label", p->session_label},
                       {"process_name", p->process_name},
                       {"peer_pid", p->peer_pid},
                       {"created_at", p->created_at},
                       {"expires_at", p->expires_at}});
    }
    return {{"requests", arr}, {"now", now_seconds()}};
}

json SshTakeoverManager::approve_request(const std::string& id) {
    std::shared_ptr<Impl::Pending> p;
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        auto it = impl_->pending.find(id);
        if (it == impl_->pending.end() || !it->second || it->second->status != "pending") {
            throw Error("not_found", "待确认的系统 ssh 接管请求不存在、已处理或已过期", 404);
        }
        p = it->second;
        p->status = "approved";
        p->cv.notify_all();
        impl_->pending.erase(it);
    }
    impl_->audit_best_effort("ssh_takeover.approved", "host", p->host_id, p->host_name,
                             "用户允许系统 ssh 接管（" + p->auth_label + "）：" + p->action + "；本终端会话内自动放行");
    return {{"id", id}, {"decision", "approved"}, {"host_id", p->host_id}, {"host_name", p->host_name}};
}

json SshTakeoverManager::deny_request(const std::string& id) {
    std::shared_ptr<Impl::Pending> p;
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        auto it = impl_->pending.find(id);
        if (it == impl_->pending.end() || !it->second || it->second->status != "pending") {
            throw Error("not_found", "待确认的系统 ssh 接管请求不存在、已处理或已过期", 404);
        }
        p = it->second;
        p->status = "denied";
        p->cv.notify_all();
        impl_->pending.erase(it);
    }
    impl_->audit_best_effort("ssh_takeover.denied", "host", p->host_id, p->host_name,
                             "用户拒绝系统 ssh 接管请求：" + p->action);
    return {{"id", id}, {"decision", "denied"}};
}

std::size_t SshTakeoverManager::pending_count() {
    std::lock_guard<std::mutex> lk(impl_->mu);
    size_t n = 0;
    for (const auto& kv : impl_->pending) {
        if (kv.second && kv.second->status == "pending") ++n;
    }
    return n;
}

} // namespace keybox
