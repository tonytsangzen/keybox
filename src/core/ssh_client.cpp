#include "ssh_client.h"

#include "crypto.h"
#include "error.h"
#include "fsutil.h"
#include "sshkey.h"
#include "terminal.h"

#include <libssh2.h>
#include <libssh2_sftp.h>
#include <nlohmann/json.hpp>
#include <openssl/hmac.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace keybox::sshclient {

namespace {

constexpr int kConnectTimeoutMs = 15000;
constexpr size_t kOutputQueueSoftLimit = 512 * 1024;

int64_t now_s() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

#ifdef _WIN32
using SocketFd = SOCKET;
using KeyboxSockLen = int;
constexpr SocketFd kInvalidSocket = INVALID_SOCKET;
void close_socket(SocketFd fd) {
    if (fd != kInvalidSocket) ::closesocket(fd);
}
void ensure_net_init() {
    static std::once_flag flag;
    std::call_once(flag, [] {
        WSADATA w{};
        WSAStartup(MAKEWORD(2, 2), &w);
    });
}
bool set_nonblocking(SocketFd fd, bool on) {
    u_long v = on ? 1 : 0;
    return ioctlsocket(fd, FIONBIO, &v) == 0;
}
constexpr short kPollIn = POLLRDNORM;
constexpr short kPollOut = POLLWRNORM;
int wait_socket(SocketFd fd, short events, int timeout_ms) {
    WSAPOLLFD pfd{};
    pfd.fd = fd;
    pfd.events = events;
    return WSAPoll(&pfd, 1, timeout_ms);
}
#else
using SocketFd = int;
using KeyboxSockLen = socklen_t;
constexpr SocketFd kInvalidSocket = -1;
void close_socket(SocketFd fd) {
    if (fd >= 0) ::close(fd);
}
void ensure_net_init() {}
bool set_nonblocking(SocketFd fd, bool on) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    flags = on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    return fcntl(fd, F_SETFL, flags) == 0;
}
constexpr short kPollIn = POLLIN;
constexpr short kPollOut = POLLOUT;
int wait_socket(SocketFd fd, short events, int timeout_ms) {
    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = events;
    return ::poll(&pfd, 1, timeout_ms);
}
#endif

void set_no_sigpipe(SocketFd fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, reinterpret_cast<const char*>(&one), sizeof(one));
#else
    (void)fd;
#endif
}

void shutdown_socket(SocketFd fd) {
    if (fd == kInvalidSocket) return;
#ifdef _WIN32
    ::shutdown(fd, SD_BOTH);
#else
    ::shutdown(fd, SHUT_RDWR);
#endif
}

// Tracks the sockets of an in-flight connection attempt so the HTTP cancel endpoint can wake
// blocking libssh2 / poll calls immediately without closing fds from another thread.
struct ConnectCancel {
    std::atomic<bool> cancelled{false};
    std::mutex mu;
    std::vector<SocketFd> sockets;

    bool is_cancelled() const { return cancelled.load(); }

    void register_socket(SocketFd fd) {
        if (fd == kInvalidSocket) return;
        std::lock_guard<std::mutex> lk(mu);
        sockets.push_back(fd);
        if (cancelled.load()) shutdown_socket(fd);
    }

    void unregister_socket(SocketFd fd) {
        if (fd == kInvalidSocket) return;
        std::lock_guard<std::mutex> lk(mu);
        sockets.erase(std::remove(sockets.begin(), sockets.end(), fd), sockets.end());
    }

    void cancel() {
        cancelled.store(true);
        std::lock_guard<std::mutex> lk(mu);
        for (SocketFd fd : sockets) shutdown_socket(fd);
    }

    // Disarms socket tracking once the connection is committed to a live session.
    void detach() {
        std::lock_guard<std::mutex> lk(mu);
        sockets.clear();
    }
};

bool make_socket_pair(SocketFd out[2], std::string& error) {
#ifdef _WIN32
    (void)out;
    error = "当前平台暂不支持经跳板机建立 SSH 隧道";
    return false;
#else
    int fds[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        error = std::string("无法创建隧道套接字：") + std::strerror(errno);
        return false;
    }
    set_no_sigpipe(fds[0]);
    set_no_sigpipe(fds[1]);
    out[0] = fds[0];
    out[1] = fds[1];
    return true;
#endif
}

int poll_two(SocketFd fd1, short ev1, SocketFd fd2, short ev2, int timeout_ms) {
#ifdef _WIN32
    WSAPOLLFD fds[2]{};
    fds[0].fd = fd1;
    fds[0].events = ev1;
    fds[1].fd = fd2;
    fds[1].events = ev2;
    return WSAPoll(fds, 2, timeout_ms);
#else
    struct pollfd fds[2]{};
    fds[0].fd = fd1;
    fds[0].events = ev1;
    fds[1].fd = fd2;
    fds[1].events = ev2;
    return ::poll(fds, 2, timeout_ms);
#endif
}

void ensure_libssh2() {
    static std::once_flag flag;
    std::call_once(flag, [] { libssh2_init(0); });
}

SocketFd tcp_connect(const std::string& host, int port, int timeout_ms, std::string& error,
                     ConnectCancel* cancel = nullptr) {
    ensure_net_init();
    if (cancel && cancel->is_cancelled()) {
        error = "连接已取消";
        return kInvalidSocket;
    }
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    std::string port_str = std::to_string(port);
    if (::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        error = (cancel && cancel->is_cancelled()) ? "连接已取消" : ("无法解析主机名: " + host);
        return kInvalidSocket;
    }
    if (cancel && cancel->is_cancelled()) {
        ::freeaddrinfo(res);
        error = "连接已取消";
        return kInvalidSocket;
    }
    SocketFd found = kInvalidSocket;
    for (auto* ai = res; ai && found == kInvalidSocket; ai = ai->ai_next) {
        if (cancel && cancel->is_cancelled()) break;
        SocketFd fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd == kInvalidSocket) continue;
        if (cancel) cancel->register_socket(fd);
        set_nonblocking(fd, true);
        int rc = ::connect(fd, ai->ai_addr, static_cast<KeyboxSockLen>(ai->ai_addrlen));
        bool connected = rc == 0;
#ifdef _WIN32
        const bool in_progress = !connected && WSAGetLastError() == WSAEWOULDBLOCK;
#else
        const bool in_progress = !connected && errno == EINPROGRESS;
#endif
        if (in_progress) {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
            for (;;) {
                if (cancel && cancel->is_cancelled()) break;
                const auto remain = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        deadline - std::chrono::steady_clock::now())
                                        .count();
                if (remain <= 0) break;
                const int slice = static_cast<int>(std::min<long long>(remain, 100));
                const int pr = wait_socket(fd, kPollOut, slice);
                if (pr > 0) {
                    int soerr = 0;
                    KeyboxSockLen slen = sizeof(soerr);
                    ::getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soerr), &slen);
                    connected = soerr == 0;
                    break;
                }
                if (pr < 0) break;
            }
        }
        if (connected && !(cancel && cancel->is_cancelled())) {
            set_nonblocking(fd, false);
            int one = 1;
            ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
            found = fd;
            break;
        }
        if (cancel) cancel->unregister_socket(fd);
        close_socket(fd);
    }
    ::freeaddrinfo(res);
    if (found == kInvalidSocket) {
        error = (cancel && cancel->is_cancelled()) ? "连接已取消" : ("无法连接到 " + host + ":" + port_str + "（连接被拒绝或超时）");
    }
    return found;
}

// Bridges a parent SSH session's direct-tcpip channel to a local socketpair end so the next
// hop (or target) can run a normal libssh2 session over the resulting socket fd.
struct Tunnel {
    LIBSSH2_SESSION* session = nullptr; // parent session (not owned)
    LIBSSH2_CHANNEL* channel = nullptr; // owned
    SocketFd poll_sock = kInvalidSocket; // parent connection socket (not owned)
    SocketFd child_fd = kInvalidSocket;  // owned socketpair end (peer is given to the child session)
    std::thread thread;
    std::atomic<bool> stop{false};

    void start() {
        thread = std::thread([this] { run(); });
    }

    void stop_and_join() {
        stop.store(true);
        if (thread.joinable()) thread.join();
    }

    void run() {
        libssh2_session_set_blocking(session, 0);
        libssh2_session_set_timeout(session, 0);
        set_nonblocking(child_fd, true);

        std::vector<char> buf(32 * 1024);
        std::string to_child;   // channel -> child socketpair
        std::string to_channel; // child socketpair -> channel
        bool child_eof = false;
        bool chan_eof = false;
        bool sent_eof = false;
        bool failed = false;
        bool child_shut = false;

        while (!stop.load() && !failed) {
            short cev = kPollIn;
            if (!to_child.empty()) cev |= kPollOut;
            if (poll_sock != kInvalidSocket) {
                poll_two(poll_sock, kPollIn, child_fd, cev, 10);
            } else {
                wait_socket(child_fd, cev, 10);
            }

            for (int i = 0; i < 8; ++i) {
                ssize_t n = libssh2_channel_read(channel, buf.data(), buf.size());
                if (n > 0) {
                    to_child.append(buf.data(), static_cast<size_t>(n));
                    if (to_child.size() >= 256 * 1024) break;
                    continue;
                }
                if (n == 0) {
                    if (libssh2_channel_eof(channel)) chan_eof = true;
                    break;
                }
                if (n == LIBSSH2_ERROR_EAGAIN) break;
                failed = true;
                break;
            }

            size_t off = 0;
            while (off < to_child.size()) {
#ifdef _WIN32
                int n = ::send(child_fd, to_child.data() + off, static_cast<int>(to_child.size() - off), 0);
                bool would_block = (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
#else
                ssize_t n = ::send(child_fd, to_child.data() + off, to_child.size() - off, 0);
                bool would_block = (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
#endif
                if (n > 0) {
                    off += static_cast<size_t>(n);
                    continue;
                }
                if (would_block) break;
                child_eof = true;
                break;
            }
            if (off > 0) to_child.erase(0, off);

            if (!child_eof) {
                for (int i = 0; i < 4; ++i) {
                    ssize_t n = ::recv(child_fd, buf.data(), buf.size(), 0);
                    if (n > 0) {
                        to_channel.append(buf.data(), static_cast<size_t>(n));
                        if (to_channel.size() >= 256 * 1024) break;
                        continue;
                    }
                    if (n == 0) {
                        child_eof = true;
                        break;
                    }
#ifdef _WIN32
                    if (WSAGetLastError() == WSAEWOULDBLOCK) break;
#else
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
#endif
                    failed = true;
                    break;
                }
            }

            while (!to_channel.empty() && !failed) {
                ssize_t n = libssh2_channel_write(channel, to_channel.data(), to_channel.size());
                if (n > 0) {
                    to_channel.erase(0, static_cast<size_t>(n));
                    continue;
                }
                if (n == LIBSSH2_ERROR_EAGAIN) break;
                failed = true;
                break;
            }

            if (child_eof && !sent_eof && to_channel.empty()) {
                int rc = libssh2_channel_send_eof(channel);
                if (rc == 0 || rc != LIBSSH2_ERROR_EAGAIN) sent_eof = true;
            }
            if (chan_eof && to_child.empty() && !child_shut) {
#ifdef _WIN32
                ::shutdown(child_fd, SD_SEND);
#else
                ::shutdown(child_fd, SHUT_WR);
#endif
                child_shut = true;
            }
            if (chan_eof && to_child.empty()) break;
            if (child_eof && sent_eof && chan_eof && to_child.empty()) break;
        }

        if (channel) {
            libssh2_session_set_blocking(session, 1);
            libssh2_session_set_timeout(session, 500);
            libssh2_channel_send_eof(channel);
            libssh2_channel_close(channel);
            libssh2_channel_free(channel);
            channel = nullptr;
        }
        if (child_fd != kInvalidSocket) {
#ifdef _WIN32
            ::shutdown(child_fd, SD_BOTH);
#else
            ::shutdown(child_fd, SHUT_RDWR);
#endif
            close_socket(child_fd);
            child_fd = kInvalidSocket;
        }
    }
};

struct Conn {
    SocketFd sock = kInvalidSocket;
    LIBSSH2_SESSION* session = nullptr;
    std::shared_ptr<Conn> parent;      // outer hop whose tunnel carries this connection
    std::unique_ptr<Tunnel> tunnel;    // tunnel from this session to the next inner hop/target
    std::shared_ptr<ConnectCancel> cancel;

    Conn() = default;
    ~Conn() = default;
    Conn(const Conn&) = delete;
    Conn& operator=(const Conn&) = delete;
    Conn(Conn&& other) noexcept
        : sock(other.sock), session(other.session), parent(std::move(other.parent)), tunnel(std::move(other.tunnel)),
          cancel(std::move(other.cancel)) {
        other.sock = kInvalidSocket;
        other.session = nullptr;
    }
    Conn& operator=(Conn&& other) noexcept {
        if (this != &other) {
            sock = other.sock;
            session = other.session;
            parent = std::move(other.parent);
            tunnel = std::move(other.tunnel);
            cancel = std::move(other.cancel);
            other.sock = kInvalidSocket;
            other.session = nullptr;
        }
        return *this;
    }
};

void abort_conn(Conn& c) {
    if (c.tunnel) {
        c.tunnel->stop_and_join();
        c.tunnel.reset();
    }
    if (c.session) {
        libssh2_session_free(c.session);
        c.session = nullptr;
    }
    if (c.sock != kInvalidSocket) {
        if (c.cancel) c.cancel->unregister_socket(c.sock);
        close_socket(c.sock);
        c.sock = kInvalidSocket;
    }
    if (c.parent) {
        abort_conn(*c.parent);
        c.parent.reset();
    }
}

void close_conn(Conn& c) {
    if (c.tunnel) {
        c.tunnel->stop_and_join();
        c.tunnel.reset();
    }
    if (c.session) {
        libssh2_session_set_blocking(c.session, 1);
        libssh2_session_set_timeout(c.session, 1000);
        libssh2_session_disconnect(c.session, "bye");
        libssh2_session_free(c.session);
        c.session = nullptr;
    }
    if (c.sock != kInvalidSocket) {
        if (c.cancel) c.cancel->unregister_socket(c.sock);
        close_socket(c.sock);
        c.sock = kInvalidSocket;
    }
    if (c.parent) {
        close_conn(*c.parent);
        c.parent.reset();
    }
}

std::string ssh_error_text(LIBSSH2_SESSION* session) {
    if (!session) return "未知错误";
    char* msg = nullptr;
    int len = 0;
    int err = libssh2_session_last_error(session, &msg, &len, 0);
    std::string text = (msg && len > 0) ? std::string(msg, static_cast<size_t>(len)) : "";
    if (text.empty()) text = "libssh2 错误 " + std::to_string(err);
    return text;
}

std::string hostkey_type_name(int type) {
    switch (type) {
        case LIBSSH2_HOSTKEY_TYPE_RSA: return "ssh-rsa";
        case LIBSSH2_HOSTKEY_TYPE_DSS: return "ssh-dss";
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_256: return "ecdsa-sha2-nistp256";
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_384: return "ecdsa-sha2-nistp384";
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_521: return "ecdsa-sha2-nistp521";
        case LIBSSH2_HOSTKEY_TYPE_ED25519: return "ssh-ed25519";
        default: return "unknown";
    }
}

std::string hostkey_fingerprint(LIBSSH2_SESSION* session) {
    const char* hash = libssh2_hostkey_hash(session, LIBSSH2_HOSTKEY_HASH_SHA256);
    if (!hash) return "";
    return "SHA256:" + crypto::b64_encode_nopad(std::string_view(hash, 32));
}

struct PendingHostKey {
    std::string id;
    int64_t host_id = 0;
    std::string host_name;
    std::string username;
    std::string hostname;
    int port = 0;
    std::string key_type;
    std::string key_blob;
    std::string fingerprint;
    std::string stored_fingerprint;
    bool mismatch = false;
    int64_t created_at = 0;
    int64_t expires_at = 0;
    std::string status = "pending"; // pending | approved | denied | timeout | cancelled
    std::condition_variable cv;
};

std::mutex pending_host_keys_mu;
std::map<std::string, std::shared_ptr<PendingHostKey>> pending_host_keys;

void prune_pending_host_keys_locked() {
    const int64_t now = now_s();
    for (auto it = pending_host_keys.begin(); it != pending_host_keys.end();) {
        auto p = it->second;
        if (p && p->status == "pending" && p->expires_at <= now) {
            p->status = "timeout";
            p->cv.notify_all();
            it = pending_host_keys.erase(it);
        } else {
            ++it;
        }
    }
}

std::shared_ptr<PendingHostKey> register_pending_host_key(const HostRow& host, const std::string& key_type,
                                                          const std::string& key_blob, const std::string& fingerprint,
                                                          const std::string& stored_fingerprint, bool mismatch) {
    std::lock_guard<std::mutex> lk(pending_host_keys_mu);
    prune_pending_host_keys_locked();
    while (pending_host_keys.size() >= 32) {
        auto oldest = pending_host_keys.begin();
        for (auto it = pending_host_keys.begin(); it != pending_host_keys.end(); ++it) {
            if (it->second->expires_at < oldest->second->expires_at) oldest = it;
        }
        if (oldest->second) {
            oldest->second->status = "cancelled";
            oldest->second->cv.notify_all();
        }
        pending_host_keys.erase(oldest);
    }
    auto p = std::make_shared<PendingHostKey>();
    p->id = "kh_" + crypto::random_hex(12);
    p->host_id = host.id;
    p->host_name = host.name;
    p->username = host.username;
    p->hostname = host.hostname;
    p->port = host.port;
    p->key_type = key_type;
    p->key_blob = key_blob;
    p->fingerprint = fingerprint;
    p->stored_fingerprint = stored_fingerprint;
    p->mismatch = mismatch;
    p->created_at = now_s();
    p->expires_at = p->created_at + 120;
    pending_host_keys[p->id] = p;
    return p;
}

void verify_host_key(Conn& c, const HostCredentials& creds, Service& service) {
    const HostRow& host = creds.host;
    if (host.ignore_known_hosts) return;
    size_t key_len = 0;
    int key_type = 0;
    const char* raw = libssh2_session_hostkey(c.session, &key_len, &key_type);
    if (!raw || key_len == 0) throw Error("ssh_error", "无法获取远程主机密钥", 502);
    const std::string key_name = hostkey_type_name(key_type);
    const std::string fingerprint = hostkey_fingerprint(c.session);
    if (fingerprint.empty()) throw Error("host_key_error", "无法计算远程主机密钥指纹", 502);
    const std::string key_blob = crypto::b64_encode(std::string_view(raw, key_len));
    const json check = service.known_host_verify(host.hostname, host.port, key_name, key_blob);
    const std::string status = check.value("status", "");
    if (status == "match") return;
    if (status != "unknown" && status != "mismatch") throw Error("host_key_error", "校验远程主机密钥失败", 502);

    const bool mismatch = status == "mismatch";
    const std::string stored_fp = mismatch ? check.value("stored_fingerprint", "") : "";
    auto pending = register_pending_host_key(host, key_name, key_blob, fingerprint, stored_fp, mismatch);
    std::string final_status;
    {
        std::unique_lock<std::mutex> lk(pending_host_keys_mu);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
        pending->cv.wait_until(lk, deadline, [&] { return pending->status != "pending"; });
        if (pending->status == "pending") pending->status = "timeout";
        final_status = pending->status;
        auto it = pending_host_keys.find(pending->id);
        if (it != pending_host_keys.end() && it->second == pending) pending_host_keys.erase(it);
    }
    if (final_status == "approved") {
        try {
            service.known_host_trust(host.hostname, host.port, key_name, key_blob, fingerprint);
        } catch (const Error& e) {
            throw Error("host_key_trust_failed", std::string("无法保存主机密钥到 Keybox known_hosts 数据库：") + e.what(), 500);
        }
        return;
    }
    if (final_status == "denied") {
        throw Error("host_key_denied", "用户拒绝信任该 SSH 主机密钥，已中止连接", 403);
    }
    if (final_status == "timeout") {
        throw Error("host_key_timeout", "等待用户确认主机密钥超时，已中止连接", 408);
    }
    throw Error("host_key_cancelled", "主机密钥确认已取消，已中止连接", 503);
}

struct KbdintCtx {
    const std::string* username = nullptr;
    const std::string* password = nullptr;
};

LIBSSH2_USERAUTH_KBDINT_RESPONSE_FUNC(kbdint_callback) {
    auto* ctx = (abstract && *abstract) ? static_cast<KbdintCtx*>(*abstract) : nullptr;
    for (int i = 0; i < num_prompts; ++i) {
        std::string prompt;
        if (prompts && prompts[i].text && prompts[i].length > 0) {
            prompt.assign(reinterpret_cast<const char*>(prompts[i].text), prompts[i].length);
        }
        std::string lower_prompt;
        lower_prompt.reserve(prompt.size());
        for (char c : prompt) lower_prompt.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        const bool asks_username = lower_prompt.find("password") == std::string::npos &&
                                   (lower_prompt.find("user") != std::string::npos ||
                                    lower_prompt.find("login") != std::string::npos ||
                                    lower_prompt.find("account") != std::string::npos);
        std::string answer;
        if (ctx) {
            if (asks_username && ctx->username) answer = *ctx->username;
            else if (ctx->password) answer = *ctx->password;
        }
        responses[i].text = static_cast<char*>(std::malloc(std::max<size_t>(1, answer.size())));
        if (responses[i].text && !answer.empty()) std::memcpy(responses[i].text, answer.data(), answer.size());
        responses[i].length = static_cast<unsigned int>(answer.size());
    }
}

void setup_hop_session(Conn& c, const HostCredentials& creds, Service& service, int timeout_ms,
                       ConnectCancel* cancel = nullptr) {
    auto cancelled = [&]() { return cancel && cancel->is_cancelled(); };
    auto throw_cancelled = [&]() -> void { throw Error("cancelled", "SSH 连接已取消", 409); };
    if (cancelled()) throw_cancelled();
    c.session = libssh2_session_init();
    if (!c.session) throw Error("ssh_error", "无法初始化 SSH 会话", 502);
    libssh2_session_set_blocking(c.session, 1);
    libssh2_session_set_timeout(c.session, timeout_ms);
    int rc = libssh2_session_handshake(c.session, c.sock);
    if (rc != 0) {
        if (cancelled()) throw_cancelled();
        std::string msg = ssh_error_text(c.session);
        throw Error("handshake_failed", "SSH 握手失败（" + creds.host.hostname + "）：" + msg, 502);
    }
    if (cancelled()) throw_cancelled();

    verify_host_key(c, creds, service);
    if (cancelled()) throw_cancelled();

    const std::string& user = creds.host.username;
    std::string auth_err;
    if (creds.use_key) {
        rc = libssh2_userauth_publickey_frommemory(
            c.session, user.c_str(), user.size(), creds.public_key.data(), creds.public_key.size(),
            creds.private_key.data(), creds.private_key.size(), creds.passphrase.empty() ? nullptr : creds.passphrase.c_str());
        if (rc != 0) auth_err = ssh_error_text(c.session);
    } else {
        // Ask the server which password-based methods are actually offered. Many PAM servers
        // disable "password" and only allow "keyboard-interactive"; trying password first can
        // consume an authentication attempt and make the subsequent keyboard-interactive fail.
        std::string offered_methods;
        if (const char* methods = libssh2_userauth_list(c.session, user.c_str(),
                                                        static_cast<unsigned int>(user.size()))) {
            offered_methods = methods;
        }
        const bool offers_keyboard_interactive =
            offered_methods.empty() || offered_methods.find("keyboard-interactive") != std::string::npos;
        const bool offers_password =
            offered_methods.empty() || offered_methods.find("password") != std::string::npos;
        auto try_keyboard_interactive = [&]() {
            if (!offers_keyboard_interactive || cancelled()) return;
            KbdintCtx ctx{&user, &creds.password};
            *libssh2_session_abstract(c.session) = &ctx;
            rc = libssh2_userauth_keyboard_interactive_ex(c.session, user.c_str(),
                                                          static_cast<unsigned int>(user.size()), kbdint_callback);
            *libssh2_session_abstract(c.session) = nullptr;
            if (rc != 0) auth_err = ssh_error_text(c.session);
        };
        if (offers_keyboard_interactive && !offers_password) {
            try_keyboard_interactive();
        } else {
            if (offers_password) {
                rc = libssh2_userauth_password_ex(c.session, user.c_str(), static_cast<unsigned int>(user.size()),
                                                  creds.password.c_str(),
                                                  static_cast<unsigned int>(creds.password.size()), nullptr);
                if (rc != 0) auth_err = ssh_error_text(c.session);
            }
            if (rc != 0 && offers_keyboard_interactive) try_keyboard_interactive();
        }
    }
    if (rc != 0 && cancelled()) throw_cancelled();
    if (!libssh2_userauth_authenticated(c.session)) {
        if (auth_err.empty()) auth_err = "服务器拒绝了认证凭据";
        const std::string prefix = creds.use_key
                                       ? "SSH 公钥认证失败（请检查密钥口令是否正确、公钥是否已加入服务器的 authorized_keys）："
                                       : "SSH 密码认证失败：";
        throw Error("auth_failed", prefix + auth_err, 409);
    }
    if (cancelled()) throw_cancelled();

    libssh2_session_set_timeout(c.session, 30000);
}

Conn open_connection_chain(const std::vector<const HostCredentials*>& hops, Service& service, int timeout_ms,
                           const std::shared_ptr<ConnectCancel>& cancel = nullptr) {
    ensure_libssh2();
    if (hops.empty()) throw Error("invalid_input", "缺少 SSH 连接凭据", 400);
    std::shared_ptr<Conn> current;
    for (size_t i = 0; i < hops.size(); ++i) {
        const HostCredentials& hop = *hops[i];
        if (cancel && cancel->is_cancelled()) throw Error("cancelled", "SSH 连接已取消", 409);
        auto next = std::make_shared<Conn>();
        next->cancel = cancel;
        try {
            if (i == 0) {
                if (hop.use_proxy && hop.proxy.valid()) {
                    ProxyError perr;
                    const ProxySocket raw_sock =
                        proxy_connect_target(hop.proxy, hop.host.hostname, hop.host.port, timeout_ms, perr,
                                             cancel ? &cancel->cancelled : nullptr);
                    if (raw_sock == kInvalidProxySocket) {
                        if (cancel && cancel->is_cancelled()) throw Error("cancelled", "SSH 连接已取消", 409);
                        const std::string code = perr.code.empty() ? "proxy_unavailable" : perr.code;
                        throw Error(code, perr.message.empty() ? "经代理连接失败" : perr.message, 502);
                    }
                    next->sock = static_cast<SocketFd>(raw_sock);
                    if (cancel) cancel->register_socket(next->sock);
                    set_nonblocking(next->sock, false);
                    int one = 1;
                    ::setsockopt(next->sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
                } else {
                    std::string net_err;
                    next->sock = tcp_connect(hop.host.hostname, hop.host.port, timeout_ms, net_err, cancel.get());
                    if (next->sock == kInvalidSocket) {
                        if (cancel && cancel->is_cancelled()) throw Error("cancelled", "SSH 连接已取消", 409);
                        throw Error("connect_failed", net_err, 502);
                    }
                }
            } else {
                if (!current || !current->session) throw Error("ssh_error", "跳板会话不可用", 502);
                LIBSSH2_CHANNEL* ch = libssh2_channel_direct_tcpip_ex(
                    current->session, hop.host.hostname.c_str(), hop.host.port, "127.0.0.1", 0);
                if (!ch) {
                    if (cancel && cancel->is_cancelled()) throw Error("cancelled", "SSH 连接已取消", 409);
                    std::string msg = ssh_error_text(current->session);
                    throw Error("jump_tunnel_failed",
                                "无法通过跳板机建立到 " + hop.host.hostname + ":" + std::to_string(hop.host.port) + " 的隧道：" + msg,
                                502);
                }
                SocketFd pair[2] = {kInvalidSocket, kInvalidSocket};
                std::string perr;
                if (!make_socket_pair(pair, perr)) {
                    libssh2_channel_free(ch);
                    throw Error("jump_unsupported", perr, 502);
                }
                if (cancel) cancel->register_socket(pair[0]);
                current->tunnel = std::make_unique<Tunnel>();
                current->tunnel->session = current->session;
                current->tunnel->channel = ch;
                current->tunnel->poll_sock = current->sock;
                current->tunnel->child_fd = pair[1];
                current->tunnel->start();
                next->sock = pair[0];
                next->parent = current;
            }
            setup_hop_session(*next, hop, service, timeout_ms, cancel.get());
        } catch (...) {
            if (next->parent || next->session || next->sock != kInvalidSocket || next->tunnel) {
                abort_conn(*next);
            } else if (current) {
                abort_conn(*current);
            }
            if (cancel && cancel->is_cancelled()) throw Error("cancelled", "SSH 连接已取消", 409);
            throw;
        }
        current = next;
    }
    return std::move(*current);
}

Conn open_connection(const std::vector<HostCredentials>& chain, Service& service, int timeout_ms,
                     const std::shared_ptr<ConnectCancel>& cancel = nullptr) {
    std::vector<const HostCredentials*> hops;
    hops.reserve(chain.size());
    for (const auto& c : chain) hops.push_back(&c);
    return open_connection_chain(hops, service, timeout_ms, cancel);
}

std::string extract_first_mac_address(const std::string& text) {
    auto hex = [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; };
    auto normalize = [](const std::string& raw) -> std::string {
        std::string h;
        for (char c : raw) {
            if (c == ':' || c == '-' || c == '.') continue;
            h.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        if (h.size() != 12 || h == "000000000000" || h == "ffffffffffff") return "";
        std::string out;
        for (size_t i = 0; i < 12; i += 2) {
            if (!out.empty()) out.push_back(':');
            out.append(h, i, 2);
        }
        return out;
    };
    for (size_t i = 0; i < text.size(); ++i) {
        if (i + 17 <= text.size()) {
            const char sep = text[i + 2];
            bool ok = (sep == ':' || sep == '-');
            for (int part = 0; ok && part < 6; ++part) {
                const size_t p = i + static_cast<size_t>(part) * 3;
                if (!hex(text[p]) || !hex(text[p + 1])) ok = false;
                else if (part < 5 && text[p + 2] != sep) ok = false;
            }
            if (ok) {
                std::string mac = normalize(text.substr(i, 17));
                if (!mac.empty()) return mac;
            }
        }
        if (i + 14 <= text.size() && text[i + 4] == '.' && text[i + 9] == '.') {
            bool ok = true;
            for (size_t k = 0; k < 14; ++k) {
                if (k == 4 || k == 9) continue;
                if (!hex(text[i + k])) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                std::string mac = normalize(text.substr(i, 14));
                if (!mac.empty()) return mac;
            }
        }
    }
    return "";
}

// Best-effort remote MAC discovery on an already-authenticated SSH session (used at connect time).
std::string query_remote_mac(LIBSSH2_SESSION* session) {
    if (!session) return "";
    libssh2_session_set_blocking(session, 1);
    libssh2_session_set_timeout(session, 800);
    LIBSSH2_CHANNEL* ch = libssh2_channel_open_session(session);
    if (!ch) {
        libssh2_session_set_timeout(session, 30000);
        return "";
    }
    std::string out;
    const char* cmd = "sh -c 'cat /sys/class/net/*/address 2>/dev/null; ifconfig -a 2>/dev/null; ip link 2>/dev/null'";
    if (libssh2_channel_exec(ch, cmd) == 0) {
        char buf[4096];
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1200);
        while (out.size() < 32768 && std::chrono::steady_clock::now() < deadline) {
            ssize_t n = libssh2_channel_read(ch, buf, sizeof(buf));
            if (n > 0) {
                out.append(buf, static_cast<size_t>(n));
                continue;
            }
            if (n == 0 || n == LIBSSH2_ERROR_EAGAIN) break;
            break;
        }
    }
    libssh2_channel_close(ch);
    libssh2_channel_free(ch);
    libssh2_session_set_timeout(session, 30000);
    return extract_first_mac_address(out);
}

// ---------------------------------------------------------------------------
// Path helpers
// ---------------------------------------------------------------------------

std::string join_remote(const std::string& dir, const std::string& name) {
    if (name.empty()) return dir.empty() ? "/" : dir;
    if (name[0] == '/') return name;
    if (dir.empty() || dir == "/") return "/" + name;
    if (dir.back() == '/') return dir + name;
    return dir + "/" + name;
}

std::string parent_remote(const std::string& path) {
    size_t pos = path.find_last_of('/');
    if (pos == std::string::npos) return "/";
    if (pos == 0) return "/";
    return path.substr(0, pos);
}

std::string basename_remote(const std::string& path) {
    if (path == "/") return "";
    size_t pos = path.find_last_of('/');
    if (pos == std::string::npos) return path;
    return path.substr(pos + 1);
}

std::string normalize_remote(const std::string& base, const std::string& raw) {
    std::string s = raw;
    if (s.find('\0') != std::string::npos) throw Error("invalid_input", "远程路径包含非法字符", 400);
    if (s.empty()) return base.empty() ? "/" : base;
    if (s[0] != '/') s = join_remote(base.empty() ? "/" : base, s);
    std::vector<std::string> parts;
    size_t i = 0;
    while (i < s.size()) {
        size_t j = s.find('/', i);
        if (j == std::string::npos) j = s.size();
        std::string seg = s.substr(i, j - i);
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

bool sanitize_rel_name(const std::string& raw, std::string& out) {
    if (raw.empty() || raw.size() > 4096) return false;
    std::string s = raw;
    for (char& ch : s) {
        if (ch == '\\') ch = '/';
    }
    std::vector<std::string> parts;
    size_t i = 0;
    while (i < s.size()) {
        size_t j = s.find('/', i);
        if (j == std::string::npos) j = s.size();
        std::string seg = s.substr(i, j - i);
        if (!seg.empty() && seg != ".") {
            if (seg == "..") return false;
            for (unsigned char ch : seg) {
                if (ch < 0x20 || ch == 0x7f) return false;
            }
            parts.push_back(seg);
        }
        i = j + 1;
    }
    if (parts.empty()) return false;
    out.clear();
    for (size_t k = 0; k < parts.size(); ++k) {
        if (k) out += '/';
        out += parts[k];
    }
    return out.size() <= 4096;
}

// ---------------------------------------------------------------------------
// Terminal session model
// ---------------------------------------------------------------------------

enum class EventKind { Output, Exit };

struct OutputEvent {
    EventKind kind = EventKind::Output;
    uint64_t seq = 0;
    std::string data;  // Output: raw terminal bytes
    int exit_code = 0; // Exit
    std::string error; // Exit
};

struct SshSession {
    std::string id;
    int64_t host_id = 0;
    std::string host_name;
    std::string hostname;
    std::string username;
    int port = 22;
    int64_t created_at = 0;

    std::atomic<bool> stop{false};
    std::mutex mu;
    std::condition_variable cv;
    std::deque<OutputEvent> events;
    size_t queued_bytes = 0;
    uint64_t next_seq = 1;
    std::map<uint64_t, uint64_t> sub_cursors; // stream subscription id -> last sent seq

    std::string input;
    int cols = 100;
    int rows = 30;
    int pending_cols = 100;
    int pending_rows = 30;
    bool resize_dirty = false;

    bool closed = false;
    bool thread_done = false;
    std::string status = "connected"; // connected | closed | error
    int exit_code = -1;
    std::string error;

    std::thread thread;
    std::mutex join_mu;

    // Lazy SFTP connection used by file browsing/mkdir and download expansion.
    std::mutex sftp_mu;
    struct SftpHandle* sftp = nullptr;
};

void prune_locked(SshSession& s) {
    while (!s.events.empty() && s.events.front().kind == EventKind::Output) {
        bool drop = false;
        if (!s.sub_cursors.empty()) {
            uint64_t min_cursor = UINT64_MAX;
            for (const auto& kv : s.sub_cursors) min_cursor = std::min(min_cursor, kv.second);
            drop = s.events.front().seq <= min_cursor;
        } else {
            drop = s.queued_bytes > kOutputQueueSoftLimit;
        }
        if (!drop) break;
        s.queued_bytes -= s.events.front().data.size();
        s.events.pop_front();
    }
}

void push_output(SshSession& s, std::string data) {
    if (data.empty()) return;
    std::lock_guard<std::mutex> lk(s.mu);
    OutputEvent ev;
    ev.kind = EventKind::Output;
    ev.seq = s.next_seq++;
    ev.data = std::move(data);
    s.queued_bytes += ev.data.size();
    s.events.push_back(std::move(ev));
    prune_locked(s);
    s.cv.notify_all();
}

void session_thread(std::shared_ptr<SshSession> s, Conn conn, LIBSSH2_CHANNEL* channel) {
    LIBSSH2_SESSION* session = conn.session;
    libssh2_session_set_blocking(session, 0);
    libssh2_session_set_timeout(session, 0);

    std::string pending_input;
    bool resizing = false;
    int want_cols = s->cols;
    int want_rows = s->rows;
    bool remote_eof = false;
    bool transport_error = false;
    bool read_broken = false;
    std::string err;
    int exit_code = -1;
    std::vector<char> buf(32 * 1024);

    while (!s->stop.load() && !read_broken && !remote_eof) {
        {
            std::lock_guard<std::mutex> lk(s->mu);
            if (!s->input.empty()) {
                pending_input.append(s->input);
                s->input.clear();
            }
            if (s->resize_dirty) {
                s->resize_dirty = false;
                resizing = true;
                want_cols = s->pending_cols;
                want_rows = s->pending_rows;
            }
        }

        short ev = kPollIn;
        if (!pending_input.empty()) ev |= kPollOut;
        if (conn.sock != kInvalidSocket) wait_socket(conn.sock, ev, 10);

        // Drain output reads.
        std::string out;
        for (int i = 0; i < 8; ++i) {
            ssize_t n = libssh2_channel_read(channel, buf.data(), buf.size());
            if (n > 0) {
                out.append(buf.data(), static_cast<size_t>(n));
                if (out.size() >= 64 * 1024) break;
                continue;
            }
            if (n == 0) {
                if (libssh2_channel_eof(channel)) remote_eof = true;
                break;
            }
            if (n == LIBSSH2_ERROR_EAGAIN) break;
            err = "读取终端输出失败：" + ssh_error_text(session);
            transport_error = true;
            read_broken = true;
            break;
        }
        if (!out.empty()) push_output(*s, std::move(out));
        if (read_broken) break;

        // Window size changes.
        if (resizing) {
            int rc = libssh2_channel_request_pty_size_ex(channel, want_cols, want_rows, 0, 0);
            if (rc == 0) {
                resizing = false;
            } else if (rc != LIBSSH2_ERROR_EAGAIN) {
                resizing = false; // best effort
            }
        }

        // Flush queued keyboard input.
        while (!pending_input.empty()) {
            ssize_t n = libssh2_channel_write(channel, pending_input.data(), pending_input.size());
            if (n > 0) {
                pending_input.erase(0, static_cast<size_t>(n));
            } else if (n == LIBSSH2_ERROR_EAGAIN) {
                break;
            } else {
                err = "写入终端输入失败：" + ssh_error_text(session);
                transport_error = true;
                read_broken = true;
                break;
            }
        }
    }

    if (remote_eof && !transport_error) {
        for (int i = 0; i < 32; ++i) {
            ssize_t n = libssh2_channel_read(channel, buf.data(), buf.size());
            if (n > 0) {
                push_output(*s, std::string(buf.data(), static_cast<size_t>(n)));
            } else {
                if (n == 0 && !libssh2_channel_eof(channel)) continue;
                break;
            }
        }
    }

    libssh2_session_set_blocking(session, 1);
    libssh2_session_set_timeout(session, 1500);
    if (channel) {
        if (remote_eof && !s->stop.load() && !transport_error) {
            libssh2_channel_close(channel);
            libssh2_channel_wait_closed(channel);
            exit_code = libssh2_channel_get_exit_status(channel);
        } else {
            libssh2_channel_close(channel);
        }
        libssh2_channel_free(channel);
    }
    if (transport_error) libssh2_session_set_timeout(session, 500);
    close_conn(conn);

    {
        std::lock_guard<std::mutex> lk(s->mu);
        if (s->stop.load()) {
            s->status = "closed";
            s->exit_code = -1;
            s->error.clear();
        } else if (transport_error) {
            s->status = "error";
            s->exit_code = -1;
            s->error = err;
        } else {
            s->status = "closed";
            s->exit_code = exit_code;
            s->error.clear();
        }
        OutputEvent ev;
        ev.kind = EventKind::Exit;
        ev.seq = s->next_seq++;
        ev.exit_code = s->exit_code;
        ev.error = s->error;
        s->events.push_back(std::move(ev));
        s->closed = true;
        prune_locked(*s);
    }
    s->cv.notify_all();

    {
        std::lock_guard<std::mutex> lk(s->mu);
        s->thread_done = true;
    }
    s->cv.notify_all();
}

// ---------------------------------------------------------------------------
// SFTP helpers
// ---------------------------------------------------------------------------

struct SftpHandle {
    Conn conn;
    LIBSSH2_SFTP* sftp = nullptr;
    bool has_home = false;
    std::string home;
};

void close_sftp_handle(SftpHandle& h) {
    if (h.sftp) {
        libssh2_sftp_shutdown(h.sftp);
        h.sftp = nullptr;
    }
    close_conn(h.conn);
}

std::string sftp_error_text(SftpHandle& h) {
    unsigned long code = libssh2_sftp_last_error(h.sftp);
    std::string msg = ssh_error_text(h.conn.session);
    if (code != 0) msg += "（SFTP " + std::to_string(code) + "）";
    return msg;
}

std::string remote_home(SftpHandle& h) {
    if (h.has_home) return h.home;
    char buf[4096];
    int n = libssh2_sftp_realpath(h.sftp, ".", buf, static_cast<unsigned int>(sizeof(buf) - 1));
    if (n > 0) {
        h.home.assign(buf, static_cast<size_t>(n));
    } else {
        h.home = "/";
    }
    h.has_home = true;
    return h.home;
}

bool sftp_lstat(LIBSSH2_SFTP* sftp, const std::string& path, LIBSSH2_SFTP_ATTRIBUTES& attrs) {
    std::memset(&attrs, 0, sizeof(attrs));
    return libssh2_sftp_stat_ex(sftp, path.c_str(), static_cast<unsigned int>(path.size()), LIBSSH2_SFTP_LSTAT,
                                &attrs) == 0;
}

bool sftp_stat(LIBSSH2_SFTP* sftp, const std::string& path, LIBSSH2_SFTP_ATTRIBUTES& attrs) {
    std::memset(&attrs, 0, sizeof(attrs));
    return libssh2_sftp_stat_ex(sftp, path.c_str(), static_cast<unsigned int>(path.size()), LIBSSH2_SFTP_STAT,
                                &attrs) == 0;
}

bool sftp_ensure_dir(LIBSSH2_SFTP* sftp, const std::string& dir, std::string& err) {
    if (dir.empty() || dir == "/") return true;
    std::string cur;
    size_t i = 0;
    while (i < dir.size()) {
        while (i < dir.size() && dir[i] == '/') ++i;
        size_t j = dir.find('/', i);
        if (j == std::string::npos) j = dir.size();
        if (j > i) {
            cur += "/";
            cur.append(dir, i, j - i);
            LIBSSH2_SFTP_ATTRIBUTES attrs;
            if (sftp_stat(sftp, cur, attrs)) {
                if ((attrs.permissions & LIBSSH2_SFTP_S_IFMT) != LIBSSH2_SFTP_S_IFDIR) {
                    err = "远程路径不是目录：" + cur;
                    return false;
                }
            } else {
                int rc = libssh2_sftp_mkdir_ex(sftp, cur.c_str(), static_cast<unsigned int>(cur.size()), 0755);
                if (rc != 0 && libssh2_sftp_last_error(sftp) != LIBSSH2_FX_FILE_ALREADY_EXISTS && !sftp_stat(sftp, cur, attrs)) {
                    err = "无法创建远程目录 " + cur + "（SFTP " + std::to_string(libssh2_sftp_last_error(sftp)) + "）";
                    return false;
                }
            }
        }
        i = j;
    }
    return true;
}

bool sftp_list_entries(LIBSSH2_SFTP* sftp, const std::string& dir,
                       std::vector<std::pair<std::string, LIBSSH2_SFTP_ATTRIBUTES>>& entries, std::string& err) {
    LIBSSH2_SFTP_HANDLE* dh = libssh2_sftp_open_ex(sftp, dir.c_str(), static_cast<unsigned int>(dir.size()),
                                                   LIBSSH2_FXF_READ, 0, LIBSSH2_SFTP_OPENDIR);
    if (!dh) {
        err = "无法打开远程目录 " + dir + "（SFTP " + std::to_string(libssh2_sftp_last_error(sftp)) + "）";
        return false;
    }
    char namebuf[4096];
    LIBSSH2_SFTP_ATTRIBUTES attrs;
    bool ok = true;
    for (;;) {
        std::memset(&attrs, 0, sizeof(attrs));
        int n = libssh2_sftp_readdir(dh, namebuf, sizeof(namebuf) - 1, &attrs);
        if (n == 0) break;
        if (n < 0) {
            err = "读取远程目录失败（SFTP " + std::to_string(libssh2_sftp_last_error(sftp)) + "）";
            ok = false;
            break;
        }
        std::string name(namebuf, static_cast<size_t>(n));
        if (name == "." || name == "..") continue;
        entries.emplace_back(std::move(name), attrs);
    }
    libssh2_sftp_close_handle(dh);
    return ok;
}

// ---------------------------------------------------------------------------
// Authorized keys deployment helpers
// ---------------------------------------------------------------------------

std::string sftp_msg(LIBSSH2_SESSION* session, LIBSSH2_SFTP* sftp) {
    unsigned long code = libssh2_sftp_last_error(sftp);
    std::string msg = ssh_error_text(session);
    if (code != 0) msg += "（SFTP " + std::to_string(code) + "）";
    return msg;
}

bool authorized_key_present(const std::string& content, const std::string& key_type, const std::string& key_b64) {
    size_t pos = 0;
    while (pos < content.size()) {
        size_t nl = content.find('\n', pos);
        if (nl == std::string::npos) nl = content.size();
        std::string line = content.substr(pos, nl - pos);
        pos = nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t start = 0;
        while (start < line.size() && (line[start] == ' ' || line[start] == '\t')) ++start;
        if (start >= line.size() || line[start] == '#') continue;
        std::istringstream ss(line.substr(start));
        std::string tok;
        std::string prev;
        while (ss >> tok) {
            if (prev == key_type && tok == key_b64) return true;
            prev = tok;
        }
    }
    return false;
}

void sftp_write_all(LIBSSH2_SESSION* session, LIBSSH2_SFTP* sftp, const std::string& path, const std::string& data,
                    uint64_t mode) {
    LIBSSH2_SFTP_HANDLE* fh = libssh2_sftp_open_ex(
        sftp, path.c_str(), static_cast<unsigned int>(path.size()),
        LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC, 0600, LIBSSH2_SFTP_OPENFILE);
    if (!fh) throw Error("sftp_error", "无法写入远程文件 " + path + "：" + sftp_msg(session, sftp), 502);
    size_t off = 0;
    bool ok = true;
    std::string err;
    while (off < data.size()) {
        size_t chunk = std::min<size_t>(data.size() - off, 16 * 1024);
        ssize_t n = libssh2_sftp_write(fh, data.data() + off, chunk);
        if (n > 0) {
            off += static_cast<size_t>(n);
            continue;
        }
        if (n == LIBSSH2_ERROR_EAGAIN) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            continue;
        }
        err = sftp_msg(session, sftp);
        ok = false;
        break;
    }
    int close_rc = libssh2_sftp_close_handle(fh);
    if (!ok || close_rc < 0) {
        throw Error("sftp_error", "写入远程文件 " + path + " 失败：" + (ok ? sftp_msg(session, sftp) : err), 502);
    }
    LIBSSH2_SFTP_ATTRIBUTES attrs{};
    attrs.flags = LIBSSH2_SFTP_ATTR_PERMISSIONS;
    attrs.permissions = static_cast<unsigned long>(mode & 0777);
    libssh2_sftp_setstat(sftp, path.c_str(), &attrs);
}

void sftp_write_atomic(LIBSSH2_SESSION* session, LIBSSH2_SFTP* sftp, const std::string& target,
                       const std::string& data, uint64_t mode) {
    std::string tmp = join_remote(parent_remote(target), ".authorized_keys.keybox-" + crypto::random_hex(4) + ".tmp");
    try {
        sftp_write_all(session, sftp, tmp, data, mode);
    } catch (...) {
        libssh2_sftp_unlink_ex(sftp, tmp.c_str(), static_cast<unsigned int>(tmp.size()));
        throw;
    }
    int rc = libssh2_sftp_rename_ex(sftp, tmp.c_str(), static_cast<unsigned int>(tmp.size()), target.c_str(),
                                    static_cast<unsigned int>(target.size()),
                                    LIBSSH2_SFTP_RENAME_OVERWRITE | LIBSSH2_SFTP_RENAME_ATOMIC |
                                        LIBSSH2_SFTP_RENAME_NATIVE);
#if defined(LIBSSH2_VERSION_NUM) && LIBSSH2_VERSION_NUM >= 0x010b01
    if (rc != 0) {
        rc = libssh2_sftp_posix_rename_ex(sftp, tmp.c_str(), tmp.size(), target.c_str(), target.size());
    }
#endif
    if (rc != 0) {
        // Fallback for servers without atomic overwrite rename: rewrite the target in place.
        libssh2_sftp_unlink_ex(sftp, tmp.c_str(), static_cast<unsigned int>(tmp.size()));
        sftp_write_all(session, sftp, target, data, mode);
    }
}

std::string trim_copy(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

// ---------------------------------------------------------------------------
// Transfer model
// ---------------------------------------------------------------------------

struct TransferItem {
    std::string name;        // display / relative name
    std::string local_path;  // upload source or download destination
    std::string remote_path; // upload destination or download source
    uint64_t size = 0;
    uint64_t transferred = 0;
    uint64_t mode = 0644;
    int64_t mtime = 0;
    std::string status = "pending"; // pending | running | done | failed | canceled
    std::string error;
    bool staged = false;
    std::string staged_id;
};

struct TransferJob {
    std::string id;
    std::string session_id;
    int64_t host_id = 0;
    std::string host_name;
    std::string direction; // upload | download
    std::string remote_dir; // upload destination directory
    std::string local_dir;  // download destination directory
    std::vector<TransferItem> items;
    std::string status = "queued"; // queued | running | done | partial | failed | canceled
    std::string error;
    int64_t created_at = 0;
    int64_t updated_at = 0;
    bool finished = false;
    std::atomic<bool> stop{false};
    std::mutex mu;
    std::vector<HostCredentials> chain;
    std::thread thread;
    std::mutex join_mu;
};

struct ForwardClient {
    std::atomic<bool> stop{false};
    std::atomic<bool> done{false};
    std::mutex mu;
    SocketFd fd = kInvalidSocket;

    void shutdown_fd() {
        std::lock_guard<std::mutex> lk(mu);
        if (fd != kInvalidSocket) {
#ifdef _WIN32
            ::shutdown(fd, SD_BOTH);
#else
            ::shutdown(fd, SHUT_RDWR);
#endif
        }
    }

    void close_fd() {
        std::lock_guard<std::mutex> lk(mu);
        if (fd != kInvalidSocket) {
            close_socket(fd);
            fd = kInvalidSocket;
        }
    }
};

struct ForwardRuntime {
    int64_t id = 0;
    std::string name;
    int64_t via_host_id = 0;
    int local_port = 0;
    std::string remote_host;
    int remote_port = 0;
    bool persistent = false;
    std::atomic<bool> stop{false};
    SocketFd listen_fd = kInvalidSocket;
    std::thread accept_thread;
    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::shared_ptr<ForwardClient>> clients;
    int active = 0;
    uint64_t total = 0;
    uint64_t reconnect_count = 0;
    std::string last_error;
    int64_t started_at = 0;
    int64_t last_recovered_at = 0;
};

struct StagedUpload {
    std::string id;
    std::string name;
    std::string path;
    uint64_t size = 0;
    int64_t created_at = 0;
};

struct StreamSub {
    uint64_t id = 0;
    std::shared_ptr<SshSession> session;
};

void zero_creds(HostCredentials& c) {
    crypto::secure_zero(c.private_key);
    crypto::secure_zero(c.passphrase);
    crypto::secure_zero(c.password);
}

json item_json(const TransferItem& it) {
    return {{"name", it.name},
            {"size", it.size},
            {"transferred", it.transferred},
            {"status", it.status},
            {"error", it.error}};
}

json job_json_locked(const TransferJob& j) {
    uint64_t total = 0;
    uint64_t moved = 0;
    json items = json::array();
    for (const auto& it : j.items) {
        total += it.size;
        moved += std::min(it.transferred, it.size);
        items.push_back(item_json(it));
    }
    return {{"id", j.id},
            {"session_id", j.session_id},
            {"direction", j.direction},
            {"status", j.status},
            {"error", j.error},
            {"items", items},
            {"total_bytes", total},
            {"transferred_bytes", moved},
            {"remote_dir", j.remote_dir},
            {"local_dir", j.local_dir},
            {"created_at", j.created_at},
            {"updated_at", j.updated_at}};
}

int64_t fs_mtime_s(const fs::path& p) {
    std::error_code ec;
    auto ft = fs::last_write_time(p, ec);
    if (ec) return now_s();
    auto sctp = std::chrono::time_point_cast<std::chrono::system_clock::duration>(
        ft - fs::file_time_type::clock::now() + std::chrono::system_clock::now());
    return static_cast<int64_t>(std::chrono::system_clock::to_time_t(sctp));
}

std::string get_string_param(const json& obj, const char* key, const std::string& def = "") {
    if (!obj.contains(key) || obj[key].is_null()) return def;
    if (!obj[key].is_string()) throw Error("invalid_input", std::string("参数 ") + key + " 必须为字符串", 400);
    return obj[key].get<std::string>();
}

} // namespace

// ---------------------------------------------------------------------------
// Authorized keys deployment
// ---------------------------------------------------------------------------

AuthorizedKeyDeployResult deploy_authorized_key(Service& service, const std::vector<HostCredentials>& chain,
                                                const std::string& public_key, const std::string& key_label) {
    const std::string pub = trim_copy(public_key);
    std::istringstream pss(pub);
    std::string key_type;
    std::string key_b64;
    pss >> key_type >> key_b64;
    if (key_type.empty() || key_b64.empty()) {
        throw Error("invalid_input", "公钥内容无效，无法部署", 400);
    }

    Conn conn = open_connection(chain, service, kConnectTimeoutMs);
    LIBSSH2_SFTP* sftp = nullptr;
    try {
        sftp = libssh2_sftp_init(conn.session);
        if (!sftp) throw Error("sftp_error", "无法启动 SFTP 子系统：" + ssh_error_text(conn.session), 502);

        char homebuf[4096];
        int hn = libssh2_sftp_realpath(sftp, ".", homebuf, static_cast<unsigned int>(sizeof(homebuf) - 1));
        std::string home = hn > 0 ? std::string(homebuf, static_cast<size_t>(hn)) : "/";
        const std::string dotssh = join_remote(home, ".ssh");
        const std::string auth_path = join_remote(dotssh, "authorized_keys");

        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        bool dotssh_ok = libssh2_sftp_stat_ex(sftp, dotssh.c_str(), static_cast<unsigned int>(dotssh.size()),
                                              LIBSSH2_SFTP_LSTAT, &attrs) == 0;
        if (dotssh_ok) {
            unsigned long fmt = (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS)
                                    ? (attrs.permissions & LIBSSH2_SFTP_S_IFMT)
                                    : 0;
            if (fmt == LIBSSH2_SFTP_S_IFLNK) {
                throw Error("unsafe_remote_path", "远程 ~/.ssh 是符号链接，已拒绝写入", 409);
            }
            if (fmt != LIBSSH2_SFTP_S_IFDIR) {
                throw Error("unsafe_remote_path", "远程 ~/.ssh 不是目录，无法部署公钥", 409);
            }
        } else {
            int rc = libssh2_sftp_mkdir_ex(sftp, dotssh.c_str(), static_cast<unsigned int>(dotssh.size()), 0700);
            if (rc != 0) {
                LIBSSH2_SFTP_ATTRIBUTES check{};
                if (libssh2_sftp_stat_ex(sftp, dotssh.c_str(), static_cast<unsigned int>(dotssh.size()),
                                         LIBSSH2_SFTP_LSTAT, &check) != 0) {
                    throw Error("sftp_error", "无法创建远程 ~/.ssh 目录：" + sftp_msg(conn.session, sftp), 502);
                }
            } else {
                LIBSSH2_SFTP_ATTRIBUTES set{};
                set.flags = LIBSSH2_SFTP_ATTR_PERMISSIONS;
                set.permissions = 0700;
                libssh2_sftp_setstat(sftp, dotssh.c_str(), &set);
            }
        }

        std::string content;
        uint64_t existing_mode = 0600;
        LIBSSH2_SFTP_ATTRIBUTES fa{};
        if (libssh2_sftp_stat_ex(sftp, auth_path.c_str(), static_cast<unsigned int>(auth_path.size()),
                                 LIBSSH2_SFTP_LSTAT, &fa) == 0) {
            unsigned long fmt = (fa.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS)
                                    ? (fa.permissions & LIBSSH2_SFTP_S_IFMT)
                                    : 0;
            if (fmt == LIBSSH2_SFTP_S_IFLNK) {
                throw Error("unsafe_remote_path", "远程 authorized_keys 是符号链接，已拒绝写入", 409);
            }
            if (fmt != LIBSSH2_SFTP_S_IFREG) {
                throw Error("unsafe_remote_path", "远程 authorized_keys 不是普通文件，无法部署公钥", 409);
            }
            if (fa.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) existing_mode = fa.permissions & 0777;
            uint64_t sz = (fa.flags & LIBSSH2_SFTP_ATTR_SIZE) ? static_cast<uint64_t>(fa.filesize) : 0;
            if (sz > 4u * 1024 * 1024) {
                throw Error("remote_path_error", "远程 authorized_keys 文件过大，已停止操作", 409);
            }
            if (sz > 0) {
                LIBSSH2_SFTP_HANDLE* fh = libssh2_sftp_open_ex(
                    sftp, auth_path.c_str(), static_cast<unsigned int>(auth_path.size()), LIBSSH2_FXF_READ, 0,
                    LIBSSH2_SFTP_OPENFILE);
                if (!fh) throw Error("sftp_error", "无法读取远程 authorized_keys：" + sftp_msg(conn.session, sftp), 502);
                char buf[4096];
                ssize_t n = 0;
                bool read_ok = true;
                while ((n = libssh2_sftp_read(fh, buf, sizeof(buf))) > 0) {
                    content.append(buf, static_cast<size_t>(n));
                    if (content.size() > 4u * 1024 * 1024) {
                        read_ok = false;
                        break;
                    }
                }
                if (n < 0) read_ok = false;
                int close_rc = libssh2_sftp_close_handle(fh);
                if (!read_ok || close_rc < 0) {
                    throw Error("sftp_error", "读取远程 authorized_keys 失败：" + sftp_msg(conn.session, sftp), 502);
                }
            }
        }

        AuthorizedKeyDeployResult result;
        result.path = auth_path;
        result.already_present = authorized_key_present(content, key_type, key_b64);
        result.changed = !result.already_present;
        if (!result.already_present) {
            std::string updated = content;
            if (!updated.empty() && updated.back() != '\n') updated.push_back('\n');
            updated += key_type + " " + key_b64 + "\n";
            sftp_write_atomic(conn.session, sftp, auth_path, updated, existing_mode ? existing_mode : 0600);
        }
        (void)key_label;
        libssh2_sftp_shutdown(sftp);
        sftp = nullptr;
        close_conn(conn);
        return result;
    } catch (...) {
        if (sftp) libssh2_sftp_shutdown(sftp);
        abort_conn(conn);
        throw;
    }
}

AuthorizedKeyDeployResult deploy_authorized_key(Service& service, const HostCredentials& creds,
                                                const std::string& public_key, const std::string& key_label) {
    std::vector<HostCredentials> chain{creds};
    return deploy_authorized_key(service, chain, public_key, key_label);
}

// ---------------------------------------------------------------------------
// Manager implementation
// ---------------------------------------------------------------------------

struct SshClientManager::Impl {
    Service& service;
    std::string ssh_dir;
    std::string upload_dir;

    std::mutex mu;
    std::map<std::string, std::shared_ptr<SshSession>> sessions;

    std::mutex connect_mu;
    std::map<std::string, std::shared_ptr<ConnectCancel>> connects;

    struct ConnectAttempt {
        Impl& impl;
        std::string id;
        std::shared_ptr<ConnectCancel> cancel;
        ConnectAttempt(Impl& impl_ref, std::string attempt_id, std::shared_ptr<ConnectCancel> token)
            : impl(impl_ref), id(std::move(attempt_id)), cancel(std::move(token)) {}
        ConnectAttempt(const ConnectAttempt&) = delete;
        ConnectAttempt& operator=(const ConnectAttempt&) = delete;
        ~ConnectAttempt() {
            if (id.empty()) return;
            std::lock_guard<std::mutex> lk(impl.connect_mu);
            auto it = impl.connects.find(id);
            if (it != impl.connects.end() && it->second == cancel) impl.connects.erase(it);
        }
    };

    bool cancel_connect_impl(const std::string& id) {
        std::shared_ptr<ConnectCancel> c;
        {
            std::lock_guard<std::mutex> lk(connect_mu);
            auto it = connects.find(id);
            if (it == connects.end()) return false;
            c = it->second;
        }
        c->cancel();
        return true;
    }

    void cancel_all_connects_impl() {
        std::vector<std::shared_ptr<ConnectCancel>> list;
        {
            std::lock_guard<std::mutex> lk(connect_mu);
            for (const auto& kv : connects) list.push_back(kv.second);
        }
        for (const auto& c : list) c->cancel();
    }

    std::mutex subs_mu;
    std::map<uint64_t, std::shared_ptr<StreamSub>> subs;
    uint64_t next_sub_id = 1;

    std::mutex jobs_mu;
    std::map<std::string, std::shared_ptr<TransferJob>> jobs;

    std::mutex uploads_mu;
    std::map<std::string, StagedUpload> uploads;

    std::mutex forwards_mu;
    std::map<int64_t, std::shared_ptr<ForwardRuntime>> forwards;
    std::map<int64_t, std::string> forward_supervisor_errors;
    std::map<int64_t, std::chrono::steady_clock::time_point> forward_retry_after;
    std::map<int64_t, int> forward_retry_attempts;
    SshClientManager* manager = nullptr;
    std::thread forward_supervisor;
    std::atomic<bool> forward_supervisor_stop{false};
    std::mutex forward_supervisor_mu;
    std::condition_variable forward_supervisor_cv;

    std::atomic<bool> shutdown_done{false};

    explicit Impl(Service& svc)
        : service(svc),
          ssh_dir(svc.ssh_dir()),
          upload_dir((fs::path(svc.data_dir()) / "tmp" / "uploads").string()) {}

    // ---- session lookup ----
    std::shared_ptr<SshSession> require_session(const std::string& id) {
        std::lock_guard<std::mutex> lk(mu);
        auto it = sessions.find(id);
        if (it == sessions.end()) throw Error("session_not_found", "SSH 会话不存在或已关闭", 404);
        return it->second;
    }

    std::shared_ptr<SshSession> require_open_session(const std::string& id) {
        auto s = require_session(id);
        std::lock_guard<std::mutex> lk(s->mu);
        if (s->closed) throw Error("session_closed", "SSH 会话已结束", 409);
        return s;
    }

    json session_json_locked(const SshSession& s) {
        return {{"id", s.id},
                {"host_id", s.host_id},
                {"host_name", s.host_name},
                {"hostname", s.hostname},
                {"username", s.username},
                {"port", s.port},
                {"status", s.status},
                {"exit_code", s.exit_code},
                {"error", s.error},
                {"created_at", s.created_at},
                {"cols", s.cols},
                {"rows", s.rows}};
    }

    // ---- SFTP thread-safe access ----
    template <typename Fn>
    auto with_sftp(SshSession& s, Fn&& fn) -> decltype(fn(std::declval<SftpHandle&>())) {
        std::lock_guard<std::mutex> lk(s.sftp_mu);
        if (!s.sftp) {
            std::vector<HostCredentials> chain = service.host_connection_chain(s.host_id, s.hostname);
            auto* handle = new SftpHandle();
            try {
                handle->conn = open_connection(chain, service, kConnectTimeoutMs);
                handle->sftp = libssh2_sftp_init(handle->conn.session);
                if (!handle->sftp) {
                    std::string msg = "无法启动 SFTP 子系统：" + ssh_error_text(handle->conn.session);
                    close_conn(handle->conn);
                    throw Error("sftp_error", msg, 502);
                }
            } catch (...) {
                for (auto& c : chain) zero_creds(c);
                delete handle;
                throw;
            }
            for (auto& c : chain) zero_creds(c);
            s.sftp = handle;
        }
        try {
            return fn(*s.sftp);
        } catch (...) {
            close_sftp_handle(*s.sftp);
            delete s.sftp;
            s.sftp = nullptr;
            throw;
        }
    }

    void reset_sftp(SshSession& s) {
        std::lock_guard<std::mutex> lk(s.sftp_mu);
        if (s.sftp) {
            close_sftp_handle(*s.sftp);
            delete s.sftp;
            s.sftp = nullptr;
        }
    }

    // ---- transfer job helpers ----
    void expand_local_upload(const std::string& local_path, const std::string& remote_dir,
                             std::vector<TransferItem>& out) {
        fs::path p(local_path);
        if (!p.is_absolute()) throw Error("invalid_input", "本地路径必须为绝对路径：" + local_path, 400);
        std::error_code ec;
        auto lst = fs::symlink_status(p, ec);
        if (ec || lst.type() == fs::file_type::not_found) {
            throw Error("local_path_error", "本地路径不存在：" + local_path, 404);
        }
        if (fs::is_symlink(lst)) throw Error("local_path_error", "不支持上传符号链接：" + local_path, 400);

        auto make_item = [&](const fs::path& file, const std::string& rel_raw) {
            std::string rel;
            if (!sanitize_rel_name(rel_raw, rel)) {
                throw Error("invalid_input", "文件名包含非法字符：" + file.filename().string(), 400);
            }
            uint64_t size = 0;
            uint64_t mode = 0644;
            int64_t mtime = fs_mtime_s(file);
#ifndef _WIN32
            struct stat st{};
            if (::lstat(file.c_str(), &st) != 0) {
                throw Error("local_path_error", "无法读取本地文件：" + file.string(), 400);
            }
            if (!S_ISREG(st.st_mode)) return;
            size = static_cast<uint64_t>(st.st_size);
            mode = static_cast<uint64_t>(st.st_mode & 0777);
            mtime = static_cast<int64_t>(st.st_mtime);
#else
            std::error_code szec;
            size = static_cast<uint64_t>(fs::file_size(file, szec));
            if (szec) throw Error("local_path_error", "无法读取本地文件：" + file.string(), 400);
#endif
            TransferItem it;
            it.name = rel;
            it.local_path = file.string();
            it.remote_path = join_remote(remote_dir, rel);
            it.size = size;
            it.mode = mode;
            it.mtime = mtime;
            out.push_back(std::move(it));
        };

        if (fs::is_regular_file(lst)) {
            make_item(p, p.filename().string());
            return;
        }
        if (!fs::is_directory(lst)) {
            throw Error("local_path_error", "不支持上传该类型的文件：" + local_path, 400);
        }
        std::string base = p.filename().string();
        if (base.empty() || base == "/") base = "root";
        {
            std::string checked;
            if (!sanitize_rel_name(base, checked)) throw Error("invalid_input", "目录名包含非法字符", 400);
            base = checked;
        }
        size_t before = out.size();
        std::error_code iter_ec;
        fs::recursive_directory_iterator it(p, fs::directory_options::skip_permission_denied, iter_ec), end;
        if (iter_ec) throw Error("local_path_error", "无法读取本地目录：" + local_path, 400);
        for (; it != end; it.increment(iter_ec)) {
            if (iter_ec) {
                iter_ec.clear();
                continue;
            }
            const auto& entry = *it;
            std::error_code sec;
            auto sst = entry.symlink_status(sec);
            if (sec) {
                sec.clear();
                continue;
            }
            if (fs::is_symlink(sst)) {
                if (fs::is_directory(sst)) it.disable_recursion_pending();
                continue;
            }
            if (fs::is_directory(sst)) continue;
            if (!fs::is_regular_file(sst)) continue;
            auto rel = fs::relative(entry.path(), p, sec);
            if (sec) {
                sec.clear();
                continue;
            }
            make_item(entry.path(), base + "/" + rel.generic_string());
        }
        if (out.size() == before) {
            throw Error("invalid_input", "目录中没有可上传的普通文件：" + local_path, 400);
        }
    }

    void walk_remote_dir(SftpHandle& h, const std::string& dir, const std::string& rel_prefix,
                         const std::string& local_dir, int depth, std::vector<TransferItem>& out) {
        if (depth > 24) throw Error("invalid_input", "远程目录层级过深，已停止下载", 400);
        std::vector<std::pair<std::string, LIBSSH2_SFTP_ATTRIBUTES>> entries;
        std::string err;
        if (!sftp_list_entries(h.sftp, dir, entries, err)) {
            throw Error("remote_path_error", err, 404);
        }
        std::sort(entries.begin(), entries.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });
        for (const auto& item : entries) {
            const std::string& name = item.first;
            LIBSSH2_SFTP_ATTRIBUTES attrs = item.second;
            if (name.find('/') != std::string::npos || name.find('\\') != std::string::npos ||
                name == "." || name == "..") {
                continue;
            }
            std::string rel = rel_prefix + name;
            std::string checked;
            if (!sanitize_rel_name(rel, checked)) continue;
            std::string full = join_remote(dir, name);
            unsigned long fmt = (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS)
                                    ? (attrs.permissions & LIBSSH2_SFTP_S_IFMT)
                                    : 0;
            if (fmt == 0) {
                LIBSSH2_SFTP_ATTRIBUTES st;
                if (sftp_lstat(h.sftp, full, st)) {
                    attrs = st;
                    fmt = st.permissions & LIBSSH2_SFTP_S_IFMT;
                }
            }
            if (fmt == LIBSSH2_SFTP_S_IFDIR) {
                walk_remote_dir(h, full, checked + "/", local_dir, depth + 1, out);
            } else {
                TransferItem it;
                it.name = checked;
                std::error_code ec;
                fs::path lp = fs::path(local_dir) / fs::path(checked);
                lp = lp.lexically_normal();
                it.local_path = lp.string();
                it.remote_path = full;
                it.size = (attrs.flags & LIBSSH2_SFTP_ATTR_SIZE) ? static_cast<uint64_t>(attrs.filesize) : 0;
                it.mtime = (attrs.flags & LIBSSH2_SFTP_ATTR_ACMODTIME) ? static_cast<int64_t>(attrs.mtime) : 0;
                out.push_back(std::move(it));
            }
        }
    }

    void cancel_session_jobs(const std::string& session_id, bool join_threads) {
        std::vector<std::shared_ptr<TransferJob>> targets;
        {
            std::lock_guard<std::mutex> lk(jobs_mu);
            for (auto& kv : jobs) {
                if (kv.second->session_id == session_id && !kv.second->finished) {
                    kv.second->stop = true;
                    targets.push_back(kv.second);
                }
            }
        }
        if (!join_threads) return;
        for (auto& j : targets) {
            std::lock_guard<std::mutex> lk(j->join_mu);
            if (j->thread.joinable()) j->thread.join();
        }
    }

    bool do_upload(LIBSSH2_SESSION* session, LIBSSH2_SFTP* sftp, TransferJob& job, TransferItem& item,
                   std::string& err, bool& canceled) {
        std::string local_path, remote_path;
        uint64_t size = 0;
        uint64_t mode = 0644;
        int64_t mtime = 0;
        {
            std::lock_guard<std::mutex> lk(job.mu);
            local_path = item.local_path;
            remote_path = item.remote_path;
            size = item.size;
            mode = item.mode;
            mtime = item.mtime;
        }
        if (remote_path.find('\n') != std::string::npos || remote_path.find('\r') != std::string::npos) {
            err = "远程路径包含非法字符";
            return false;
        }
        if (!sftp_ensure_dir(sftp, parent_remote(remote_path), err)) return false;

#ifndef _WIN32
        int fd = ::open(local_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            err = "无法读取本地文件 " + local_path + "（" + std::strerror(errno) + "）";
            return false;
        }
        struct stat st{};
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            ::close(fd);
            err = "本地文件不是普通文件：" + local_path;
            return false;
        }
        size = static_cast<uint64_t>(st.st_size);
        mode = static_cast<uint64_t>(st.st_mode & 0777);
        mtime = static_cast<int64_t>(st.st_mtime);
#else
        std::ifstream in(local_path, std::ios::binary);
        if (!in) {
            err = "无法读取本地文件 " + local_path;
            return false;
        }
#endif
        {
            std::lock_guard<std::mutex> lk(job.mu);
            item.size = size;
            item.mode = mode;
            item.mtime = mtime;
        }

        LIBSSH2_CHANNEL* ch = libssh2_scp_send64(
            session, remote_path.c_str(), static_cast<int>(mode ? (mode & 0777) : 0644),
            static_cast<libssh2_int64_t>(size), static_cast<time_t>(mtime), static_cast<time_t>(mtime));
        if (!ch) {
            err = "SCP 上传失败（" + remote_path + "）：" + ssh_error_text(session);
#ifndef _WIN32
            ::close(fd);
#else
            in.close();
#endif
            return false;
        }

        std::vector<char> buf(32 * 1024);
        uint64_t sent = 0;
        bool ok = true;
        while (sent < size) {
            if (job.stop.load()) {
                canceled = true;
                ok = false;
                break;
            }
            ssize_t nr = 0;
#ifndef _WIN32
            nr = ::read(fd, buf.data(), buf.size());
            if (nr < 0) {
                if (errno == EINTR) continue;
                err = std::string("读取本地文件失败：") + std::strerror(errno);
                ok = false;
                break;
            }
#else
            in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            nr = in.gcount();
#endif
            if (nr == 0) break;
            ssize_t off = 0;
            while (off < nr) {
                if (job.stop.load()) {
                    canceled = true;
                    ok = false;
                    break;
                }
                ssize_t nw = libssh2_channel_write(ch, buf.data() + off, static_cast<size_t>(nr - off));
                if (nw > 0) {
                    off += nw;
                    sent += static_cast<uint64_t>(nw);
                } else if (nw == LIBSSH2_ERROR_EAGAIN) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                } else {
                    err = "SCP 上传写入失败（" + remote_path + "）：" + ssh_error_text(session);
                    ok = false;
                    break;
                }
            }
            if (!ok) break;
            std::lock_guard<std::mutex> lk(job.mu);
            item.transferred = sent;
            job.updated_at = now_s();
        }
        if (ok && sent != size) {
            err = "本地文件在上传过程中发生变化（预期 " + std::to_string(size) + " 字节，实际 " +
                  std::to_string(sent) + " 字节）";
            ok = false;
        }
        if (ok) {
            int rc = libssh2_channel_send_eof(ch);
            if (rc == 0) rc = libssh2_channel_wait_eof(ch);
            if (rc == 0) rc = libssh2_channel_wait_closed(ch);
            if (rc < 0) {
                err = "SCP 上传未完成（" + remote_path + "）：" + ssh_error_text(session);
                ok = false;
            }
        }
        libssh2_channel_free(ch);
#ifndef _WIN32
        ::close(fd);
#else
        in.close();
#endif
        if (!ok && sent > 0 && !remote_path.empty()) {
            // Best effort: do not leave a half-written file behind after a cancel/failure.
            libssh2_sftp_unlink_ex(sftp, remote_path.c_str(), static_cast<unsigned int>(remote_path.size()));
        }
        return ok;
    }

    bool do_download(LIBSSH2_SESSION* session, TransferJob& job, TransferItem& item, std::string& err,
                     bool& canceled) {
        std::string local_path, remote_path;
        {
            std::lock_guard<std::mutex> lk(job.mu);
            local_path = item.local_path;
            remote_path = item.remote_path;
        }
        if (remote_path.find('\n') != std::string::npos || remote_path.find('\r') != std::string::npos) {
            err = "远程路径包含非法字符";
            return false;
        }
        fs::path lp(local_path);
        std::error_code ec;
        fs::create_directories(lp.parent_path(), ec);
        if (ec) {
            err = "无法创建本地目录 " + lp.parent_path().string() + "：" + ec.message();
            return false;
        }
        std::error_code sec;
        auto lst = fs::symlink_status(lp, sec);
        if (!sec) {
            if (fs::is_symlink(lst)) {
                err = "目标路径是符号链接，拒绝写入：" + local_path;
                return false;
            }
            if (fs::is_directory(lst)) {
                err = "目标路径是目录：" + local_path;
                return false;
            }
        }

        libssh2_struct_stat st{};
        LIBSSH2_CHANNEL* ch = libssh2_scp_recv2(session, remote_path.c_str(), &st);
        if (!ch) {
            err = "SCP 下载失败（" + remote_path + "）：" + ssh_error_text(session);
            return false;
        }
        uint64_t expected = st.st_size > 0 ? static_cast<uint64_t>(st.st_size) : 0;
        {
            std::lock_guard<std::mutex> lk(job.mu);
            if (expected > 0) item.size = expected;
        }

#ifndef _WIN32
        int fd = ::open(local_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd < 0) {
            libssh2_channel_free(ch);
            err = "无法写入本地文件 " + local_path + "（" + std::strerror(errno) + "）";
            return false;
        }
#else
        std::ofstream out(local_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            libssh2_channel_free(ch);
            err = "无法写入本地文件 " + local_path;
            return false;
        }
#endif

        // SCP appends a trailing status byte after the file payload; read exactly the declared size.
        std::vector<char> buf(32 * 1024);
        uint64_t received = 0;
        bool ok = true;
        while (expected > 0 && received < expected) {
            if (job.stop.load()) {
                canceled = true;
                ok = false;
                break;
            }
            size_t want = static_cast<size_t>(std::min<uint64_t>(buf.size(), expected - received));
            ssize_t n = libssh2_channel_read(ch, buf.data(), want);
            if (n > 0) {
                size_t off = 0;
#ifndef _WIN32
                while (off < static_cast<size_t>(n)) {
                    ssize_t nw = ::write(fd, buf.data() + off, static_cast<size_t>(n) - off);
                    if (nw < 0) {
                        if (errno == EINTR) continue;
                        err = std::string("写入本地文件失败：") + std::strerror(errno);
                        ok = false;
                        break;
                    }
                    off += static_cast<size_t>(nw);
                }
#else
                out.write(buf.data(), n);
                off = static_cast<size_t>(n);
                if (!out) {
                    err = "写入本地文件失败";
                    ok = false;
                }
#endif
                if (!ok) break;
                received += static_cast<uint64_t>(off);
                std::lock_guard<std::mutex> lk(job.mu);
                item.transferred = received;
                job.updated_at = now_s();
                continue;
            }
            if (n == 0) {
                if (libssh2_channel_eof(ch)) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                continue;
            }
            if (n == LIBSSH2_ERROR_EAGAIN) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                continue;
            }
            err = "SCP 下载读取失败（" + remote_path + "）：" + ssh_error_text(session);
            ok = false;
            break;
        }
        if (ok && expected > 0 && received != expected) {
            err = "SCP 下载未完成（预期 " + std::to_string(expected) + " 字节，实际 " +
                  std::to_string(received) + " 字节）";
            ok = false;
        }
        libssh2_channel_free(ch);
#ifndef _WIN32
        ::close(fd);
#else
        out.close();
#endif
        if (!ok) {
            fsutil::remove_regular_file(local_path);
            return false;
        }
        {
            std::lock_guard<std::mutex> lk(job.mu);
            if (item.size == 0) item.size = received;
            item.transferred = received;
            job.updated_at = now_s();
        }
        return true;
    }

    void run_job(std::shared_ptr<TransferJob> job) {
        {
            std::lock_guard<std::mutex> lk(job->mu);
            job->status = "running";
            job->updated_at = now_s();
        }
        Conn conn;
        LIBSSH2_SFTP* sftp = nullptr;
        std::string open_error;
        std::vector<HostCredentials> chain = job->chain;
        try {
            conn = open_connection(chain, service, kConnectTimeoutMs);
            sftp = libssh2_sftp_init(conn.session);
            if (!sftp) open_error = "无法启动 SFTP 子系统：" + ssh_error_text(conn.session);
        } catch (const Error& e) {
            open_error = e.what();
        } catch (const std::exception& e) {
            open_error = e.what();
        }
        for (auto& c : chain) zero_creds(c);

        if (open_error.empty()) {
            for (auto& item : job->items) {
                if (job->stop.load()) break;
                {
                    std::lock_guard<std::mutex> lk(job->mu);
                    item.status = "running";
                    item.error.clear();
                    item.transferred = 0;
                    job->updated_at = now_s();
                }
                std::string err;
                bool canceled = false;
                bool ok = job->direction == "upload" ? do_upload(conn.session, sftp, *job, item, err, canceled)
                                                      : do_download(conn.session, *job, item, err, canceled);
                std::lock_guard<std::mutex> lk(job->mu);
                if (ok) {
                    item.status = "done";
                    item.transferred = item.size;
                } else if (canceled || job->stop.load()) {
                    item.status = "canceled";
                    item.error.clear();
                } else {
                    item.status = "failed";
                    item.error = err.empty() ? "传输失败" : err;
                }
                job->updated_at = now_s();
            }
        }

        if (sftp) {
            libssh2_sftp_shutdown(sftp);
            sftp = nullptr;
        }
        close_conn(conn);

        std::vector<std::pair<std::string, std::string>> staged_files;
        {
            std::lock_guard<std::mutex> lk(job->mu);
            if (!open_error.empty()) {
                for (auto& it : job->items) {
                    if (it.status != "done") {
                        it.status = "failed";
                        it.error = open_error;
                        it.transferred = 0;
                    }
                }
                job->error = open_error;
            }
            bool any_failed = false;
            bool any_done = false;
            bool any_canceled = false;
            for (auto& it : job->items) {
                if (it.status == "pending") {
                    if (job->stop.load()) {
                        it.status = "canceled";
                    } else {
                        it.status = "failed";
                        it.error = "传输中断";
                    }
                }
                if (it.status == "failed") any_failed = true;
                if (it.status == "done") any_done = true;
                if (it.status == "canceled") any_canceled = true;
                if (it.staged) staged_files.emplace_back(it.staged_id, it.local_path);
            }
            if (job->stop.load() || any_canceled) {
                job->status = "canceled";
            } else if (!any_failed) {
                job->status = "done";
            } else if (!any_done) {
                job->status = "failed";
            } else {
                job->status = "partial";
            }
            if (job->status == "done") job->error.clear();
            job->updated_at = now_s();
        }
        for (auto& c : job->chain) zero_creds(c);

        if (!staged_files.empty()) {
            std::lock_guard<std::mutex> ul(uploads_mu);
            for (const auto& sf : staged_files) {
                if (!sf.first.empty()) uploads.erase(sf.first);
                fsutil::remove_regular_file(sf.second);
            }
        }
        {
            std::lock_guard<std::mutex> lk(job->mu);
            job->finished = true;
            job->updated_at = now_s();
        }
    }

    // ---- local filesystem browsing ----
    json list_local(const std::string& input_path) {
        std::string home = fsutil::home_dir();
        std::string target = input_path;
        if (target.empty()) {
            target = home;
        } else if (target == "~") {
            target = home;
        } else if (target.rfind("~/", 0) == 0) {
            target = home + target.substr(1);
        }
        fs::path p(target);
        if (!p.is_absolute()) throw Error("invalid_input", "本地路径必须为绝对路径", 400);
        p = p.lexically_normal();
        std::error_code ec;
        if (!fs::is_directory(p, ec)) throw Error("local_path_error", "无法打开本地目录：" + p.string(), 404);

        json entries = json::array();
        fs::directory_iterator it(p, fs::directory_options::skip_permission_denied, ec), end;
        if (ec) throw Error("local_path_error", "无法读取本地目录：" + p.string(), 404);
        for (; it != end; it.increment(ec)) {
            if (ec) {
                ec.clear();
                continue;
            }
            const auto& entry = *it;
            std::error_code sec;
            auto lst = entry.symlink_status(sec);
            if (sec) {
                sec.clear();
                continue;
            }
            std::string type;
            bool is_link = fs::is_symlink(lst);
            uint64_t size = 0;
            fs::path entry_path = entry.path();
            if (is_link) {
                auto st = entry.status(sec);
                if (sec) {
                    sec.clear();
                    type = "file";
                } else if (fs::is_directory(st)) {
                    type = "dir";
                } else if (fs::is_regular_file(st)) {
                    type = "file";
                    size = static_cast<uint64_t>(entry.file_size(sec));
                    if (sec) size = 0;
                    sec.clear();
                } else {
                    continue;
                }
            } else if (fs::is_directory(lst)) {
                type = "dir";
            } else if (fs::is_regular_file(lst)) {
                type = "file";
                size = static_cast<uint64_t>(entry.file_size(sec));
                if (sec) size = 0;
                sec.clear();
            } else {
                continue;
            }
            entries.push_back({{"name", entry_path.filename().string()},
                               {"path", entry_path.string()},
                               {"type", type},
                               {"is_link", is_link},
                               {"size", size},
                               {"mtime", fs_mtime_s(entry_path)}});
        }
        std::sort(entries.begin(), entries.end(), [](const json& a, const json& b) {
            bool ad = a["type"] == "dir";
            bool bd = b["type"] == "dir";
            if (ad != bd) return ad;
            return a["name"].get<std::string>() < b["name"].get<std::string>();
        });
        fs::path downloads = fs::path(home) / "Downloads";
        std::error_code dec;
        std::string downloads_str = fs::is_directory(downloads, dec) ? downloads.string() : home;
        return {{"path", p.string()}, {"home", home}, {"downloads", downloads_str}, {"entries", entries}};
    }

    void sweep_staged() {
        int64_t cutoff = now_s() - 6 * 3600;
        std::vector<std::string> paths;
        {
            std::lock_guard<std::mutex> lk(uploads_mu);
            for (auto it = uploads.begin(); it != uploads.end();) {
                if (it->second.created_at < cutoff) {
                    paths.push_back(it->second.path);
                    it = uploads.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (const auto& p : paths) fsutil::remove_regular_file(p);
    }

    json forward_status_json(ForwardRuntime& rt) {
        json j;
        j["id"] = rt.id;
        j["running"] = !rt.stop.load();
        j["persistent"] = rt.persistent;
        j["local_port"] = rt.local_port;
        j["remote_host"] = rt.remote_host;
        j["remote_port"] = rt.remote_port;
        {
            std::lock_guard<std::mutex> lk(rt.mu);
            j["active_connections"] = rt.active;
            j["total_connections"] = rt.total;
            j["reconnect_count"] = rt.reconnect_count;
            j["last_error"] = rt.last_error;
            j["last_recovered_at"] = rt.last_recovered_at > 0 ? json(rt.last_recovered_at) : json(nullptr);
        }
        j["started_at"] = rt.started_at > 0 ? json(rt.started_at) : json(nullptr);
        return j;
    }

    static json stopped_forward_json(int64_t id, const std::string& last_error = "") {
        return json{{"id", id},         {"running", false}, {"persistent", false},
                    {"active_connections", 0}, {"total_connections", 0}, {"reconnect_count", 0},
                    {"last_recovered_at", nullptr}, {"last_error", last_error}, {"started_at", nullptr}};
    }

    void handle_forward_client(std::shared_ptr<ForwardRuntime> rt, std::shared_ptr<ForwardClient> client) {
        LIBSSH2_CHANNEL* channel = nullptr;
        Conn conn;
        bool client_closed = false;
        auto finish = [&](const std::string& error, bool set_err) {
            if (channel && conn.session) {
                libssh2_session_set_blocking(conn.session, 1);
                libssh2_session_set_timeout(conn.session, 400);
                libssh2_channel_free(channel);
                channel = nullptr;
            }
            close_conn(conn);
            if (!client_closed) client->close_fd();
            {
                std::lock_guard<std::mutex> lk(rt->mu);
                if (set_err && !error.empty()) rt->last_error = error;
                if (rt->active > 0) rt->active -= 1;
            }
            client->done.store(true);
            rt->cv.notify_all();
        };

        try {
            std::vector<HostCredentials> chain;
            try {
                chain = service.host_connection_chain(rt->via_host_id);
                conn = open_connection(chain, service, kConnectTimeoutMs);
            } catch (...) {
                for (auto& c : chain) zero_creds(c);
                throw;
            }
            for (auto& c : chain) zero_creds(c);

            channel = libssh2_channel_direct_tcpip_ex(conn.session, rt->remote_host.c_str(), rt->remote_port,
                                                      "127.0.0.1", 0);
            if (!channel) {
                std::string msg = "无法通过 SSH 主机转发到 " + rt->remote_host + ":" +
                                  std::to_string(rt->remote_port) + "：" + ssh_error_text(conn.session);
                throw Error("forward_tunnel_failed", msg, 502);
            }
            {
                std::lock_guard<std::mutex> lk(rt->mu);
                if (!rt->last_error.empty()) {
                    rt->last_error.clear();
                    rt->reconnect_count += 1;
                    rt->last_recovered_at = now_s();
                }
            }
            libssh2_session_set_blocking(conn.session, 0);
            libssh2_session_set_timeout(conn.session, 0);

            SocketFd cfd;
            {
                std::lock_guard<std::mutex> lk(client->mu);
                cfd = client->fd;
            }
            if (cfd == kInvalidSocket) throw Error("ssh_error", "客户端连接已关闭", 502);
            set_nonblocking(cfd, true);
            set_no_sigpipe(cfd);

            std::vector<char> buf(32 * 1024);
            std::string to_client;
            std::string to_remote;
            bool client_eof = false;
            bool chan_eof = false;
            bool sent_eof = false;
            bool failed = false;
            bool client_shut = false;

            while (!rt->stop.load() && !failed) {
                short cev = kPollIn;
                if (!to_client.empty()) cev |= kPollOut;
                if (conn.sock != kInvalidSocket) poll_two(conn.sock, kPollIn, cfd, cev, 10);
                else wait_socket(cfd, cev, 10);

                for (int i = 0; i < 8; ++i) {
                    ssize_t n = libssh2_channel_read(channel, buf.data(), buf.size());
                    if (n > 0) {
                        to_client.append(buf.data(), static_cast<size_t>(n));
                        if (to_client.size() >= 256 * 1024) break;
                        continue;
                    }
                    if (n == 0) {
                        if (libssh2_channel_eof(channel)) chan_eof = true;
                        break;
                    }
                    if (n == LIBSSH2_ERROR_EAGAIN) break;
                    failed = true;
                    break;
                }

                size_t off = 0;
                while (off < to_client.size()) {
#ifdef _WIN32
                    int n = ::send(cfd, to_client.data() + off, static_cast<int>(to_client.size() - off), 0);
                    bool would_block = (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
#else
                    ssize_t n = ::send(cfd, to_client.data() + off, to_client.size() - off, 0);
                    bool would_block = (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
#endif
                    if (n > 0) {
                        off += static_cast<size_t>(n);
                        continue;
                    }
                    if (would_block) break;
                    client_eof = true;
                    break;
                }
                if (off > 0) to_client.erase(0, off);

                if (!client_eof) {
                    for (int i = 0; i < 4; ++i) {
                        ssize_t n = ::recv(cfd, buf.data(), buf.size(), 0);
                        if (n > 0) {
                            to_remote.append(buf.data(), static_cast<size_t>(n));
                            if (to_remote.size() >= 256 * 1024) break;
                            continue;
                        }
                        if (n == 0) {
                            client_eof = true;
                            break;
                        }
#ifdef _WIN32
                        if (WSAGetLastError() == WSAEWOULDBLOCK) break;
#else
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
#endif
                        failed = true;
                        break;
                    }
                }

                while (!to_remote.empty() && !failed) {
                    ssize_t n = libssh2_channel_write(channel, to_remote.data(), to_remote.size());
                    if (n > 0) {
                        to_remote.erase(0, static_cast<size_t>(n));
                        continue;
                    }
                    if (n == LIBSSH2_ERROR_EAGAIN) break;
                    failed = true;
                    break;
                }

                if (client_eof && !sent_eof && to_remote.empty()) {
                    int rc = libssh2_channel_send_eof(channel);
                    if (rc == 0 || rc != LIBSSH2_ERROR_EAGAIN) sent_eof = true;
                }
                if (chan_eof && to_client.empty() && !client_shut) {
#ifdef _WIN32
                    ::shutdown(cfd, SD_SEND);
#else
                    ::shutdown(cfd, SHUT_WR);
#endif
                    client_shut = true;
                }
                if (chan_eof && to_client.empty()) break;
                if (client_eof && sent_eof && chan_eof && to_client.empty()) break;
            }
            finish("", false);
        } catch (const Error& e) {
            finish(e.what(), true);
        } catch (const std::exception& e) {
            finish(e.what(), true);
        }
    }

    void accept_forward_clients(std::shared_ptr<ForwardRuntime> rt) {
        while (!rt->stop.load()) {
            int ready = wait_socket(rt->listen_fd, kPollIn, 80);
            if (rt->stop.load()) break;
            if (ready <= 0) continue;
            for (;;) {
                SocketFd cfd = ::accept(rt->listen_fd, nullptr, nullptr);
                if (cfd == kInvalidSocket) break;
                set_no_sigpipe(cfd);
                int one = 1;
                ::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
                auto client = std::make_shared<ForwardClient>();
                client->fd = cfd;
                {
                    std::lock_guard<std::mutex> lk(rt->mu);
                    // opportunistically drop finished client records
                    rt->clients.erase(std::remove_if(rt->clients.begin(), rt->clients.end(),
                                                     [](const std::shared_ptr<ForwardClient>& c) {
                                                         return c->done.load();
                                                     }),
                                      rt->clients.end());
                    rt->clients.push_back(client);
                    rt->active += 1;
                    rt->total += 1;
                }
                try {
                    std::thread([this, rt, client] { handle_forward_client(rt, client); }).detach();
                } catch (...) {
                    client->close_fd();
                    std::lock_guard<std::mutex> lk(rt->mu);
                    rt->active -= 1;
                    rt->last_error = "无法启动端口转发处理线程";
                }
            }
        }
        if (rt->listen_fd != kInvalidSocket) {
            close_socket(rt->listen_fd);
            rt->listen_fd = kInvalidSocket;
        }
    }

    void stop_forward_runtime(const std::shared_ptr<ForwardRuntime>& rt) {
        if (!rt) return;
        rt->stop.store(true);
        if (rt->accept_thread.joinable()) rt->accept_thread.join();
        std::vector<std::shared_ptr<ForwardClient>> clients;
        {
            std::lock_guard<std::mutex> lk(rt->mu);
            clients = rt->clients;
        }
        for (auto& c : clients) c->shutdown_fd();
        {
            std::unique_lock<std::mutex> lk(rt->mu);
            rt->cv.wait_for(lk, std::chrono::seconds(4), [&] { return rt->active == 0; });
            rt->clients.clear();
        }
    }

    void stop_all_forwards_impl() {
        std::vector<std::shared_ptr<ForwardRuntime>> runtimes;
        {
            std::lock_guard<std::mutex> lk(forwards_mu);
            for (auto& kv : forwards) runtimes.push_back(kv.second);
            forwards.clear();
            forward_supervisor_errors.clear();
        }
        for (auto& rt : runtimes) stop_forward_runtime(rt);
    }

    void stop_forwards_for_host_impl(int64_t via_host_id) {
        std::vector<std::shared_ptr<ForwardRuntime>> runtimes;
        {
            std::lock_guard<std::mutex> lk(forwards_mu);
            for (auto it = forwards.begin(); it != forwards.end();) {
                if (it->second->via_host_id == via_host_id) {
                    runtimes.push_back(it->second);
                    it = forwards.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (auto& rt : runtimes) stop_forward_runtime(rt);
    }

    void start_forward_supervisor() {
        if (forward_supervisor.joinable()) return;
        forward_supervisor_stop.store(false);
        forward_supervisor = std::thread([this] { forward_supervisor_loop(); });
    }

    void stop_forward_supervisor() {
        {
            std::lock_guard<std::mutex> lk(forward_supervisor_mu);
            forward_supervisor_stop.store(true);
        }
        forward_supervisor_cv.notify_all();
        if (forward_supervisor.joinable()) forward_supervisor.join();
    }

    void forward_supervisor_loop();
    void ensure_persistent_forwards();

    void close_sessions_and_jobs() {
        cancel_all_connects_impl();
        {
            std::lock_guard<std::mutex> lk(subs_mu);
            subs.clear();
        }
        std::vector<std::shared_ptr<TransferJob>> js;
        {
            std::lock_guard<std::mutex> lk(jobs_mu);
            for (auto& kv : jobs) {
                kv.second->stop = true;
                js.push_back(kv.second);
            }
        }
        for (auto& j : js) {
            std::lock_guard<std::mutex> lk(j->join_mu);
            if (j->thread.joinable()) j->thread.join();
        }
        {
            std::lock_guard<std::mutex> lk(jobs_mu);
            jobs.clear();
        }
        std::vector<std::shared_ptr<SshSession>> ss;
        {
            std::lock_guard<std::mutex> lk(mu);
            for (auto& kv : sessions) {
                kv.second->stop = true;
                ss.push_back(kv.second);
            }
        }
        for (auto& s : ss) {
            {
                std::lock_guard<std::mutex> lk(s->mu);
                s->cv.notify_all();
            }
            std::lock_guard<std::mutex> lk(s->join_mu);
            if (s->thread.joinable()) s->thread.join();
        }
        for (auto& s : ss) reset_sftp(*s);
        {
            std::lock_guard<std::mutex> lk(mu);
            sessions.clear();
        }
    }

    void shutdown() {
        if (shutdown_done.exchange(true)) return;
        stop_forward_supervisor();
        stop_all_forwards_impl();
        close_sessions_and_jobs();
        {
            std::lock_guard<std::mutex> lk(uploads_mu);
            uploads.clear();
        }
        std::error_code ec;
        auto st = fs::symlink_status(upload_dir, ec);
        if (!ec && fs::is_directory(st) && !fs::is_symlink(st)) {
            fs::remove_all(upload_dir, ec);
        }
    }
};

void SshClientManager::Impl::forward_supervisor_loop() {
    while (!forward_supervisor_stop.load()) {
        {
            std::unique_lock<std::mutex> lk(forward_supervisor_mu);
            forward_supervisor_cv.wait_for(lk, std::chrono::milliseconds(900),
                                           [this] { return forward_supervisor_stop.load(); });
            if (forward_supervisor_stop.load()) break;
        }
        try {
            ensure_persistent_forwards();
        } catch (...) {
        }
    }
}

void SshClientManager::Impl::ensure_persistent_forwards() {
    if (forward_supervisor_stop.load()) return;
    json listed;
    try {
        listed = service.list_port_forwards();
    } catch (...) {
        return;
    }
    if (!listed.is_object() || !listed.contains("forwards") || !listed["forwards"].is_array()) return;
    std::set<int64_t> persistent_ids;
    auto& retry_after = forward_retry_after;
    auto& retry_attempts = forward_retry_attempts;
    const auto now_tp = std::chrono::steady_clock::now();
    for (const auto& rule : listed["forwards"]) {
        if (!rule.is_object() || !rule.value("auto_start", false)) continue;
        const int64_t id = rule.value("id", int64_t{0});
        if (id <= 0) continue;
        persistent_ids.insert(id);
        auto retry_it = retry_after.find(id);
        if (retry_it != retry_after.end() && now_tp < retry_it->second) continue;
        bool need_start = false;
        bool stale = false;
        {
            std::lock_guard<std::mutex> lk(forwards_mu);
            auto it = forwards.find(id);
            if (it == forwards.end()) {
                need_start = true;
            } else if (it->second->stop.load() || it->second->listen_fd == kInvalidSocket) {
                need_start = true;
                stale = true;
            } else {
                it->second->persistent = true;
            }
        }
        if (!need_start) {
            retry_after.erase(id);
            retry_attempts.erase(id);
            std::lock_guard<std::mutex> lk(forwards_mu);
            forward_supervisor_errors.erase(id);
            continue;
        }
        if (!manager) continue;
        if (stale) {
            try {
                manager->stop_port_forward(id);
            } catch (...) {
            }
        }
        try {
            manager->start_port_forward(rule);
            retry_after.erase(id);
            retry_attempts.erase(id);
            std::lock_guard<std::mutex> lk(forwards_mu);
            forward_supervisor_errors.erase(id);
        } catch (const std::exception& e) {
            {
                std::lock_guard<std::mutex> lk(forwards_mu);
                forward_supervisor_errors[id] = e.what();
            }
            const int attempts = ++retry_attempts[id];
            const int shift = std::min(attempts, 4);
            const int delay_seconds = std::min(30, 2 << shift);
            retry_after[id] = std::chrono::steady_clock::now() + std::chrono::seconds(delay_seconds);
        }
    }
    for (auto it = retry_after.begin(); it != retry_after.end();) {
        if (!persistent_ids.count(it->first)) it = retry_after.erase(it);
        else ++it;
    }
    for (auto it = retry_attempts.begin(); it != retry_attempts.end();) {
        if (!persistent_ids.count(it->first)) it = retry_attempts.erase(it);
        else ++it;
    }
    {
        std::lock_guard<std::mutex> lk(forwards_mu);
        for (auto it = forward_supervisor_errors.begin(); it != forward_supervisor_errors.end();) {
            if (!persistent_ids.count(it->first)) it = forward_supervisor_errors.erase(it);
            else ++it;
        }
    }
}

// ---------------------------------------------------------------------------
// Public manager methods
// ---------------------------------------------------------------------------

SshClientManager::SshClientManager(Service& service) : impl_(std::make_unique<Impl>(service)) {
    impl_->manager = this;
    impl_->start_forward_supervisor();
}

SshClientManager::~SshClientManager() {
    if (impl_) impl_->shutdown();
}

void SshClientManager::shutdown() {
    if (impl_) impl_->shutdown();
}

void SshClientManager::close_all_sessions() {
    if (impl_) impl_->close_sessions_and_jobs();
}

bool SshClientManager::cancel_connect(const std::string& connect_id) {
    if (!impl_ || connect_id.empty()) return false;
    return impl_->cancel_connect_impl(connect_id);
}

json SshClientManager::create_session(const json& params) {
    Impl& impl = *impl_;
    if (!params.is_object()) throw Error("invalid_input", "请求参数必须为 JSON 对象", 400);
    if (!params.contains("host_id") || !params["host_id"].is_number_integer()) {
        throw Error("invalid_input", "缺少主机 ID", 400);
    }
    int64_t host_id = params["host_id"].get<int64_t>();
    int cols = params.value("cols", 100);
    int rows = params.value("rows", 30);
    cols = std::clamp(cols, 20, 500);
    rows = std::clamp(rows, 5, 200);

    std::string connect_id;
    if (params.contains("connect_id") && !params["connect_id"].is_null()) {
        if (!params["connect_id"].is_string()) throw Error("invalid_input", "connect_id 必须为字符串", 400);
        connect_id = params["connect_id"].get<std::string>();
        if (connect_id.empty() || connect_id.size() > 128) {
            throw Error("invalid_input", "connect_id 长度需为 1–128 个字符", 400);
        }
        for (unsigned char ch : connect_id) {
            if (!(std::isalnum(ch) || ch == '_' || ch == '-')) throw Error("invalid_input", "connect_id 包含无效字符", 400);
        }
    }

    std::optional<std::string> preferred_address;
    if (params.contains("address") && !params["address"].is_null()) {
        if (!params["address"].is_string()) throw Error("invalid_input", "连接地址必须为字符串", 400);
        preferred_address = params["address"].get<std::string>();
        if (preferred_address->empty() || preferred_address->size() > 253) {
            throw Error("invalid_input", "连接地址无效", 400);
        }
    }
    std::vector<HostCredentials> chain = impl.service.host_connection_chain(host_id, preferred_address, true);
    const HostRow host = chain.back().host;
    if (host.probe_status == "failed") {
        for (auto& c : chain) zero_creds(c);
        throw Error("host_unreachable", "最近一次探测未能连接到该主机，已禁用 SSH 连接；请先重新「检测连接」", 409);
    }
    if (host.username.empty() || host.hostname.empty() || host.hostname[0] == '-') {
        for (auto& c : chain) zero_creds(c);
        throw Error("invalid_host", "主机地址或用户名无效，无法建立 SSH 连接", 409);
    }
    for (unsigned char ch : host.hostname) {
        if (std::isspace(ch) || ch == '/' || ch == '\\' || ch < 0x20 || ch == 0x7f) {
            for (auto& c : chain) zero_creds(c);
            throw Error("invalid_host", "主机地址包含无效字符，无法建立 SSH 连接", 409);
        }
    }
    if (host.port < 1 || host.port > 65535) {
        for (auto& c : chain) zero_creds(c);
        throw Error("invalid_host", "主机端口无效", 409);
    }

    std::shared_ptr<ConnectCancel> cancel;
    std::unique_ptr<Impl::ConnectAttempt> attempt;
    if (!connect_id.empty()) {
        auto candidate = std::make_shared<ConnectCancel>();
        {
            std::lock_guard<std::mutex> lk(impl.connect_mu);
            if (impl.connects.count(connect_id)) {
                for (auto& c : chain) zero_creds(c);
                throw Error("conflict", "连接请求 ID 已存在", 409);
            }
            impl.connects[connect_id] = candidate;
        }
        cancel = candidate;
        attempt = std::make_unique<Impl::ConnectAttempt>(impl, connect_id, cancel);
    }
    auto is_cancelled = [&]() { return cancel && cancel->is_cancelled(); };
    auto throw_cancelled = [&]() -> void {
        for (auto& c : chain) zero_creds(c);
        throw Error("cancelled", "SSH 连接已取消", 409);
    };
    if (is_cancelled()) throw_cancelled();

    Conn conn;
    try {
        conn = open_connection(chain, impl.service, kConnectTimeoutMs, cancel);
    } catch (...) {
        for (auto& c : chain) zero_creds(c);
        if (is_cancelled()) throw Error("cancelled", "SSH 连接已取消", 409);
        throw;
    }
    if (is_cancelled()) {
        libssh2_session_set_timeout(conn.session, 500);
        libssh2_session_disconnect(conn.session, "bye");
        close_conn(conn);
        throw_cancelled();
    }

    auto fail = [&](const std::string& code, const std::string& msg, int status) -> void {
        if (conn.session) {
            libssh2_session_set_timeout(conn.session, 500);
            libssh2_session_disconnect(conn.session, "bye");
        }
        close_conn(conn);
        for (auto& c : chain) zero_creds(c);
        throw Error(code, msg, status);
    };

    LIBSSH2_CHANNEL* channel = nullptr;
    {
        // Analyze the connected machine's MAC address (best-effort) and queue a same-MAC merge request.
        const std::string remote_mac = query_remote_mac(conn.session);
        if (is_cancelled()) fail("cancelled", "SSH 连接已取消", 409);
        if (!remote_mac.empty()) {
            try {
                impl.service.report_host_mac(host.id, remote_mac);
            } catch (...) {
            }
        }
    }
    if (is_cancelled()) fail("cancelled", "SSH 连接已取消", 409);
    libssh2_session_set_blocking(conn.session, 1);
    libssh2_session_set_timeout(conn.session, 30000);
    channel = libssh2_channel_open_session(conn.session);
    if (!channel) {
        if (is_cancelled()) fail("cancelled", "SSH 连接已取消", 409);
        fail("ssh_error", "无法打开 SSH 会话通道：" + ssh_error_text(conn.session), 502);
    }
    int rc = libssh2_channel_request_pty_ex(channel, "xterm-256color", 14, nullptr, 0, cols, rows, 0, 0);
    if (rc != 0) {
        std::string msg = "无法申请终端 PTY：" + ssh_error_text(conn.session);
        libssh2_channel_free(channel);
        if (is_cancelled()) fail("cancelled", "SSH 连接已取消", 409);
        fail("ssh_error", msg, 502);
    }
    rc = libssh2_channel_shell(channel);
    if (rc != 0) {
        std::string msg = "无法启动远程 Shell：" + ssh_error_text(conn.session);
        libssh2_channel_free(channel);
        if (is_cancelled()) fail("cancelled", "SSH 连接已取消", 409);
        fail("ssh_error", msg, 502);
    }
    if (cancel) cancel->detach();
    if (is_cancelled()) {
        libssh2_channel_free(channel);
        channel = nullptr;
        fail("cancelled", "SSH 连接已取消", 409);
    }
    attempt.reset();
    cancel.reset();
    conn.cancel.reset();
    for (auto& c : chain) zero_creds(c);

    auto s = std::make_shared<SshSession>();
    s->id = "s" + crypto::random_hex(8);
    s->host_id = host.id;
    s->host_name = host.name;
    s->hostname = host.hostname;
    s->username = host.username;
    s->port = host.port;
    s->created_at = now_s();
    s->cols = cols;
    s->rows = rows;
    s->pending_cols = cols;
    s->pending_rows = rows;

    {
        std::lock_guard<std::mutex> lk(impl.mu);
        impl.sessions[s->id] = s;
    }
    try {
        s->thread = std::thread(session_thread, s, std::move(conn), channel);
    } catch (const std::exception& e) {
        {
            std::lock_guard<std::mutex> lk(impl.mu);
            impl.sessions.erase(s->id);
        }
        libssh2_channel_free(channel);
        close_conn(conn);
        throw Error("internal", std::string("无法启动 SSH 会话线程：") + e.what(), 500);
    }

    try {
        impl.service.mark_host_connected(host.id);
    } catch (const std::exception&) {
    }
    try {
        impl.service.record_audit("ssh.connect", "host", host.id, host.name,
                                  "打开内建 SSH 会话（" + host.username + "@" + host.hostname + ":" +
                                      std::to_string(host.port) + "）");
    } catch (const std::exception&) {
    }

    std::lock_guard<std::mutex> lk(s->mu);
    return impl.session_json_locked(*s);
}

json SshClientManager::list_sessions() {
    Impl& impl = *impl_;
    std::vector<std::shared_ptr<SshSession>> list;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        for (auto& kv : impl.sessions) list.push_back(kv.second);
    }
    json arr = json::array();
    for (auto& s : list) {
        std::lock_guard<std::mutex> lk(s->mu);
        arr.push_back(impl.session_json_locked(*s));
    }
    return {{"sessions", arr}};
}

json SshClientManager::get_session(const std::string& id) {
    Impl& impl = *impl_;
    auto s = impl.require_session(id);
    std::lock_guard<std::mutex> lk(s->mu);
    return impl.session_json_locked(*s);
}

json SshClientManager::list_host_key_requests() {
    std::lock_guard<std::mutex> lk(pending_host_keys_mu);
    prune_pending_host_keys_locked();
    json arr = json::array();
    for (const auto& kv : pending_host_keys) {
        const auto& p = kv.second;
        if (!p || p->status != "pending") continue;
        json item = {{"id", p->id},
                     {"host_id", p->host_id},
                     {"host_name", p->host_name},
                     {"username", p->username},
                     {"hostname", p->hostname},
                     {"port", p->port},
                     {"key_type", p->key_type},
                     {"fingerprint", p->fingerprint},
                     {"mismatch", p->mismatch},
                     {"created_at", p->created_at},
                     {"expires_at", p->expires_at}};
        if (p->mismatch) item["stored_fingerprint"] = p->stored_fingerprint;
        arr.push_back(std::move(item));
    }
    return {{"requests", arr}, {"now", now_s()}};
}

json SshClientManager::approve_host_key_request(const std::string& id) {
    std::shared_ptr<PendingHostKey> p;
    {
        std::lock_guard<std::mutex> lk(pending_host_keys_mu);
        prune_pending_host_keys_locked();
        auto it = pending_host_keys.find(id);
        if (it == pending_host_keys.end() || !it->second || it->second->status != "pending") {
            throw Error("not_found", "主机密钥确认请求不存在、已处理或已过期", 404);
        }
        p = it->second;
        p->status = "approved";
        p->cv.notify_all();
    }
    return {{"id", id}, {"decision", "approved"}, {"hostname", p->hostname}, {"port", p->port},
            {"fingerprint", p->fingerprint}};
}

json SshClientManager::deny_host_key_request(const std::string& id) {
    std::shared_ptr<PendingHostKey> p;
    {
        std::lock_guard<std::mutex> lk(pending_host_keys_mu);
        prune_pending_host_keys_locked();
        auto it = pending_host_keys.find(id);
        if (it == pending_host_keys.end() || !it->second || it->second->status != "pending") {
            throw Error("not_found", "主机密钥确认请求不存在、已处理或已过期", 404);
        }
        p = it->second;
        p->status = "denied";
        p->cv.notify_all();
    }
    return {{"id", id}, {"decision", "denied"}};
}

void SshClientManager::cancel_pending_host_keys() {
    std::lock_guard<std::mutex> lk(pending_host_keys_mu);
    for (auto& kv : pending_host_keys) {
        if (kv.second && kv.second->status == "pending") {
            kv.second->status = "cancelled";
            kv.second->cv.notify_all();
        }
    }
    pending_host_keys.clear();
}

void SshClientManager::close_session(const std::string& id) {
    Impl& impl = *impl_;
    std::shared_ptr<SshSession> s;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        auto it = impl.sessions.find(id);
        if (it == impl.sessions.end()) return;
        s = it->second;
    }
    s->stop = true;
    {
        std::lock_guard<std::mutex> lk(s->mu);
        s->cv.notify_all();
    }
    impl.cancel_session_jobs(id, true);
    {
        std::lock_guard<std::mutex> lk(s->join_mu);
        if (s->thread.joinable()) s->thread.join();
    }
    impl.reset_sftp(*s);
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        impl.sessions.erase(id);
    }
}

uint64_t SshClientManager::open_stream(const std::string& id) {
    Impl& impl = *impl_;
    auto s = impl.require_session(id);
    auto sub = std::make_shared<StreamSub>();
    {
        std::lock_guard<std::mutex> lk(impl.subs_mu);
        sub->id = impl.next_sub_id++;
        sub->session = s;
        impl.subs[sub->id] = sub;
    }
    {
        std::lock_guard<std::mutex> lk(s->mu);
        s->sub_cursors[sub->id] = 0;
    }
    return sub->id;
}

bool SshClientManager::step_stream(uint64_t sub_id, StreamSink& sink) {
    Impl& impl = *impl_;
    std::shared_ptr<StreamSub> sub;
    {
        std::lock_guard<std::mutex> lk(impl.subs_mu);
        auto it = impl.subs.find(sub_id);
        if (it == impl.subs.end()) return false;
        sub = it->second;
    }
    SshSession& s = *sub->session;
    std::string batch;
    bool finish = false;

    {
        std::unique_lock<std::mutex> lk(s.mu);
        auto pending = [&]() -> bool {
            auto it = s.sub_cursors.find(sub_id);
            uint64_t cur = (it == s.sub_cursors.end()) ? 0 : it->second;
            return !s.events.empty() && s.events.back().seq > cur;
        };
        s.cv.wait_for(lk, std::chrono::seconds(15), [&] { return s.closed || pending(); });
        if (!pending()) {
            if (s.closed) {
                lk.unlock();
                close_stream(sub_id);
                if (sink.done) sink.done();
                return true;
            }
            lk.unlock();
            if (!sink.write || !sink.write(": ping\n\n", 8)) {
                close_stream(sub_id);
                return false;
            }
            return true;
        }
        auto it = s.sub_cursors.find(sub_id);
        uint64_t cur = (it == s.sub_cursors.end()) ? 0 : it->second;
        uint64_t last_seq = cur;
        constexpr size_t kMaxBatch = 64 * 1024;
        for (const auto& ev : s.events) {
            if (ev.seq <= cur) continue;
            json j;
            if (ev.kind == EventKind::Output) {
                j = {{"type", "output"}, {"data", crypto::b64_encode(ev.data)}};
            } else {
                j = {{"type", "exit"}, {"code", ev.exit_code}, {"error", ev.error}};
            }
            batch += "data: " + j.dump(-1, ' ', false, json::error_handler_t::replace) + "\n\n";
            last_seq = ev.seq;
            if (batch.size() >= kMaxBatch) break;
        }
        lk.unlock();
        if (!sink.write || !sink.write(batch.data(), batch.size())) {
            close_stream(sub_id);
            return false;
        }
        {
            std::lock_guard<std::mutex> lk2(s.mu);
            auto sit = s.sub_cursors.find(sub_id);
            if (sit == s.sub_cursors.end()) return false;
            sit->second = last_seq;
            prune_locked(s);
            auto pit = s.sub_cursors.find(sub_id);
            uint64_t now_cur = (pit == s.sub_cursors.end()) ? last_seq : pit->second;
            bool more = !s.events.empty() && s.events.back().seq > now_cur;
            finish = s.closed && !more;
        }
    }
    if (finish) {
        close_stream(sub_id);
        if (sink.done) sink.done();
    }
    return true;
}

void SshClientManager::close_stream(uint64_t sub_id) {
    Impl& impl = *impl_;
    std::shared_ptr<StreamSub> sub;
    {
        std::lock_guard<std::mutex> lk(impl.subs_mu);
        auto it = impl.subs.find(sub_id);
        if (it == impl.subs.end()) return;
        sub = it->second;
        impl.subs.erase(it);
    }
    if (sub && sub->session) {
        std::lock_guard<std::mutex> lk(sub->session->mu);
        sub->session->sub_cursors.erase(sub_id);
        prune_locked(*sub->session);
    }
}

void SshClientManager::input(const std::string& id, const std::string& data) {
    Impl& impl = *impl_;
    auto s = impl.require_session(id);
    if (data.empty()) return;
    std::lock_guard<std::mutex> lk(s->mu);
    if (s->closed) throw Error("session_closed", "SSH 会话已结束", 409);
    if (s->input.size() + data.size() > 16u * 1024 * 1024) {
        throw Error("invalid_input", "输入数据过大", 400);
    }
    s->input.append(data);
}

void SshClientManager::resize(const std::string& id, int cols, int rows) {
    Impl& impl = *impl_;
    auto s = impl.require_session(id);
    cols = std::clamp(cols, 20, 500);
    rows = std::clamp(rows, 5, 200);
    std::lock_guard<std::mutex> lk(s->mu);
    s->cols = cols;
    s->rows = rows;
    s->pending_cols = cols;
    s->pending_rows = rows;
    s->resize_dirty = true;
}

json SshClientManager::list_remote(const std::string& id, const std::string& path) {
    Impl& impl = *impl_;
    auto s = impl.require_open_session(id);
    return impl.with_sftp(*s, [&](SftpHandle& h) -> json {
        std::string home = remote_home(h);
        std::string target = normalize_remote(home, path);
        std::vector<std::pair<std::string, LIBSSH2_SFTP_ATTRIBUTES>> raw;
        std::string err;
        if (!sftp_list_entries(h.sftp, target, raw, err)) {
            throw Error("remote_path_error", err, 404);
        }
        json entries = json::array();
        for (auto& item : raw) {
            std::string name = item.first;
            LIBSSH2_SFTP_ATTRIBUTES attrs = item.second;
            if (name.find('/') != std::string::npos || name.find('\0') != std::string::npos) continue;
            std::string full = join_remote(target, name);
            unsigned long perms = attrs.permissions;
            bool is_link = (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) &&
                           ((perms & LIBSSH2_SFTP_S_IFMT) == LIBSSH2_SFTP_S_IFLNK);
            if (is_link) {
                LIBSSH2_SFTP_ATTRIBUTES resolved;
                if (sftp_stat(h.sftp, full, resolved)) {
                    attrs = resolved;
                    perms = resolved.permissions;
                }
            }
            unsigned long fmt = (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) ? (perms & LIBSSH2_SFTP_S_IFMT) : 0;
            std::string type = "file";
            if (fmt == LIBSSH2_SFTP_S_IFDIR) type = "dir";
            else if (fmt == LIBSSH2_SFTP_S_IFREG || fmt == LIBSSH2_SFTP_S_IFLNK || fmt == 0) type = "file";
            else continue;
            entries.push_back({{"name", name},
                               {"path", full},
                               {"type", type},
                               {"is_link", is_link},
                               {"size", (attrs.flags & LIBSSH2_SFTP_ATTR_SIZE) ? static_cast<uint64_t>(attrs.filesize) : 0},
                               {"mtime", (attrs.flags & LIBSSH2_SFTP_ATTR_ACMODTIME) ? static_cast<int64_t>(attrs.mtime) : 0}});
        }
        std::sort(entries.begin(), entries.end(), [](const json& a, const json& b) {
            bool ad = a["type"] == "dir";
            bool bd = b["type"] == "dir";
            if (ad != bd) return ad;
            return a["name"].get<std::string>() < b["name"].get<std::string>();
        });
        return json{{"path", target}, {"home", home}, {"entries", entries}};
    });
}

json SshClientManager::make_remote_dir(const std::string& id, const std::string& path) {
    Impl& impl = *impl_;
    auto s = impl.require_open_session(id);
    return impl.with_sftp(*s, [&](SftpHandle& h) -> json {
        std::string home = remote_home(h);
        std::string target = normalize_remote(home, path);
        if (target == "/") throw Error("invalid_input", "不能创建根目录", 400);
        if (target.find('\n') != std::string::npos || target.find('\r') != std::string::npos) {
            throw Error("invalid_input", "远程路径包含非法字符", 400);
        }
        LIBSSH2_SFTP_ATTRIBUTES existing;
        if (sftp_lstat(h.sftp, target, existing)) {
            throw Error("remote_path_exists", "远程路径已存在：" + target, 409);
        }
        int rc = libssh2_sftp_mkdir_ex(h.sftp, target.c_str(), static_cast<unsigned int>(target.size()), 0755);
        if (rc != 0) {
            unsigned long code = libssh2_sftp_last_error(h.sftp);
            if (code == LIBSSH2_FX_FILE_ALREADY_EXISTS || sftp_lstat(h.sftp, target, existing)) {
                throw Error("remote_path_exists", "远程路径已存在：" + target, 409);
            }
            throw Error("sftp_error", "新建远程目录失败（" + target + "）：" + sftp_error_text(h), 502);
        }
        return json{{"path", target}, {"created", true}};
    });
}

std::string SshClientManager::upload_temp_dir() const {
    return impl_->upload_dir;
}

json SshClientManager::register_upload(const std::string& filename, const std::string& temp_path, uint64_t size) {
    Impl& impl = *impl_;
    impl.sweep_staged();
    std::string clean;
    {
        std::string original = filename;
        size_t pos = original.find_last_of("/\\");
        if (pos != std::string::npos) original = original.substr(pos + 1);
        std::string checked;
        if (sanitize_rel_name(original, checked) && checked.find('/') == std::string::npos) clean = checked;
    }
    if (clean.empty()) clean = "upload.bin";
    StagedUpload rec;
    rec.id = "u" + crypto::random_hex(8);
    rec.name = clean;
    rec.path = temp_path;
    rec.size = size;
    rec.created_at = now_s();
    {
        std::lock_guard<std::mutex> lk(impl.uploads_mu);
        impl.uploads[rec.id] = rec;
    }
    return json{{"upload_id", rec.id}, {"name", rec.name}, {"size", rec.size}};
}

json SshClientManager::deploy_public_key(int64_t host_id, int64_t key_id, const std::string& password,
                                         bool bind_host) {
    Impl& impl = *impl_;
    DeployKeyTarget target = impl.service.deploy_key_target(host_id, key_id);
    const HostRow& host = target.host;
    if (host.probe_status == "failed") {
        crypto::secure_zero(target.stored_password);
        throw Error("host_unreachable", "最近一次探测未能连接到该主机，已禁用连接；请先重新「检测连接」", 409);
    }
    if (host.username.empty() || host.hostname.empty() || host.hostname[0] == '-') {
        crypto::secure_zero(target.stored_password);
        throw Error("invalid_host", "主机地址或用户名无效，无法部署公钥", 409);
    }
    for (unsigned char ch : host.hostname) {
        if (std::isspace(ch) || ch == '/' || ch == '\\' || ch < 0x20 || ch == 0x7f) {
            crypto::secure_zero(target.stored_password);
            throw Error("invalid_host", "主机地址包含无效字符，无法部署公钥", 409);
        }
    }
    if (host.port < 1 || host.port > 65535) {
        crypto::secure_zero(target.stored_password);
        throw Error("invalid_host", "主机端口无效", 409);
    }

    std::string pw = password;
    if (pw.empty()) pw = target.stored_password;
    if (pw.empty()) {
        crypto::secure_zero(target.stored_password);
        throw Error("password_required", "请输入服务器登录密码（该主机未保存登录密码）", 400);
    }
    if (pw.size() > 1024) {
        crypto::secure_zero(pw);
        crypto::secure_zero(target.stored_password);
        throw Error("invalid_input", "登录密码过长（最多 1024 个字符）", 400);
    }

    std::vector<HostCredentials> chain;
    try {
        chain = impl.service.host_jump_credentials(host_id, host.hostname);
    } catch (...) {
        crypto::secure_zero(pw);
        crypto::secure_zero(target.stored_password);
        throw;
    }
    HostCredentials creds;
    creds.host = host;
    creds.use_key = false;
    creds.password = pw;
    creds.proxy = impl.service.proxy_endpoint_for_host(host.hostname);
    creds.use_proxy = creds.proxy.valid();
    chain.push_back(std::move(creds));
    AuthorizedKeyDeployResult result;
    try {
        result = deploy_authorized_key(impl.service, chain, target.public_key, target.key_name);
    } catch (...) {
        for (auto& c : chain) zero_creds(c);
        crypto::secure_zero(pw);
        crypto::secure_zero(target.stored_password);
        throw;
    }
    for (auto& c : chain) zero_creds(c);
    crypto::secure_zero(pw);
    crypto::secure_zero(target.stored_password);

    bool bound = false;
    if (bind_host) {
        impl.service.update_host(host_id, {{"auth_type", "key"}, {"key_id", key_id}});
        bound = true;
    }
    std::string detail = "通过密码部署公钥「" + target.key_name + "」到 " + result.path;
    if (result.already_present) detail += "（公钥已存在，未重复写入）";
    if (bound) detail += "；主机认证切换为该密钥";
    try {
        impl.service.record_audit("host.deploy_key", "host", host_id, host.name, detail);
    } catch (const std::exception&) {
    }

    json out;
    out["host_id"] = host_id;
    out["key_id"] = key_id;
    out["key_name"] = target.key_name;
    out["key_fingerprint"] = target.key_fingerprint;
    out["path"] = result.path;
    out["changed"] = result.changed;
    out["already_present"] = result.already_present;
    out["bound"] = bound;
    return out;
}

json SshClientManager::start_upload(const std::string& id, const json& params) {
    Impl& impl = *impl_;
    auto s = impl.require_open_session(id);
    if (!params.is_object()) throw Error("invalid_input", "请求参数必须为 JSON 对象", 400);
    std::string home = impl.with_sftp(*s, [](SftpHandle& h) { return remote_home(h); });
    std::string remote_dir = normalize_remote(home, get_string_param(params, "remote_dir", ""));
    if (remote_dir.find('\n') != std::string::npos || remote_dir.find('\r') != std::string::npos) {
        throw Error("invalid_input", "远程目录包含非法字符", 400);
    }
    if (!params.contains("items") || !params["items"].is_array() || params["items"].empty()) {
        throw Error("invalid_input", "缺少待上传文件列表", 400);
    }
    std::vector<TransferItem> items;
    for (const auto& raw : params["items"]) {
        if (!raw.is_object()) throw Error("invalid_input", "上传项格式无效", 400);
        if (raw.contains("upload_id") && raw["upload_id"].is_string()) {
            std::string uid = raw["upload_id"].get<std::string>();
            StagedUpload staged;
            {
                std::lock_guard<std::mutex> lk(impl.uploads_mu);
                auto it = impl.uploads.find(uid);
                if (it == impl.uploads.end()) throw Error("upload_not_found", "上传暂存文件不存在或已过期", 404);
                staged = it->second;
            }
            std::string name = raw.contains("name") && raw["name"].is_string()
                                   ? raw["name"].get<std::string>()
                                   : staged.name;
            std::string rel;
            if (!sanitize_rel_name(name, rel)) throw Error("invalid_input", "上传文件名无效", 400);
            TransferItem it;
            it.name = rel;
            it.local_path = staged.path;
            it.remote_path = join_remote(remote_dir, rel);
            it.size = staged.size;
            it.mode = 0644;
            it.mtime = now_s();
            it.staged = true;
            it.staged_id = uid;
            items.push_back(std::move(it));
        } else if (raw.contains("local_path") && raw["local_path"].is_string()) {
            std::string lp = raw["local_path"].get<std::string>();
            size_t before = items.size();
            impl.expand_local_upload(lp, remote_dir, items);
            if (items.size() == before) throw Error("invalid_input", "没有可上传的文件：" + lp, 400);
        } else {
            throw Error("invalid_input", "上传项缺少 local_path 或 upload_id", 400);
        }
    }
    if (items.empty()) throw Error("invalid_input", "没有可上传的文件", 400);

    std::vector<HostCredentials> chain = impl.service.host_connection_chain(s->host_id, s->hostname);
    auto job = std::make_shared<TransferJob>();
    job->id = "j" + crypto::random_hex(8);
    job->session_id = id;
    job->host_id = s->host_id;
    job->host_name = s->host_name;
    job->direction = "upload";
    job->remote_dir = remote_dir;
    job->items = std::move(items);
    job->created_at = job->updated_at = now_s();
    job->chain = std::move(chain);
    {
        std::lock_guard<std::mutex> lk(impl.jobs_mu);
        impl.jobs[job->id] = job;
    }
    job->thread = std::thread([&impl, job] { impl.run_job(job); });
    try {
        impl.service.record_audit("ssh.upload", "host", job->host_id, job->host_name,
                                  "SCP 批量上传 " + std::to_string(job->items.size()) + " 个文件到 " + remote_dir);
    } catch (const std::exception&) {
    }
    std::lock_guard<std::mutex> lk(job->mu);
    return job_json_locked(*job);
}

json SshClientManager::start_download(const std::string& id, const json& params) {
    Impl& impl = *impl_;
    auto s = impl.require_open_session(id);
    if (!params.is_object()) throw Error("invalid_input", "请求参数必须为 JSON 对象", 400);
    std::string local_dir_raw = get_string_param(params, "local_dir", "");
    if (local_dir_raw.empty()) throw Error("invalid_input", "缺少本地下载目录", 400);
    fs::path local_dir(local_dir_raw);
    if (!local_dir.is_absolute()) throw Error("invalid_input", "本地下载目录必须为绝对路径", 400);
    local_dir = local_dir.lexically_normal();
    std::string local_dir_str = local_dir.string();
    if (!params.contains("items") || !params["items"].is_array() || params["items"].empty()) {
        throw Error("invalid_input", "缺少待下载文件列表", 400);
    }
    std::vector<TransferItem> items;
    impl.with_sftp(*s, [&](SftpHandle& h) {
        std::string home = remote_home(h);
        for (const auto& raw : params["items"]) {
            if (!raw.is_object()) throw Error("invalid_input", "下载项格式无效", 400);
            std::string raw_path = get_string_param(raw, "remote_path", "");
            if (raw_path.empty()) throw Error("invalid_input", "下载项缺少 remote_path", 400);
            std::string target = normalize_remote(home, raw_path);
            if (target.find('\n') != std::string::npos || target.find('\r') != std::string::npos) {
                throw Error("invalid_input", "远程路径包含非法字符", 400);
            }
            LIBSSH2_SFTP_ATTRIBUTES attrs;
            if (!sftp_lstat(h.sftp, target, attrs)) {
                throw Error("remote_path_error", "无法访问远程路径 " + target + "：" + sftp_error_text(h), 404);
            }
            unsigned long fmt = attrs.permissions & LIBSSH2_SFTP_S_IFMT;
            if (fmt == LIBSSH2_SFTP_S_IFDIR) {
                std::string base = target == "/" ? "" : basename_remote(target);
                std::string prefix;
                if (!base.empty()) {
                    if (!sanitize_rel_name(base, prefix)) throw Error("invalid_input", "远程目录名无效：" + base, 400);
                    prefix += "/";
                }
                size_t before = items.size();
                impl.walk_remote_dir(h, target, prefix, local_dir_str, 0, items);
                if (items.size() == before) {
                    // Empty remote directory: nothing to transfer, still allow the job with zero items? Keep explicit error.
                    throw Error("invalid_input", "远程目录为空：" + target, 400);
                }
            } else if (fmt == LIBSSH2_SFTP_S_IFREG || fmt == LIBSSH2_SFTP_S_IFLNK) {
                std::string base = basename_remote(target);
                std::string checked;
                if (!sanitize_rel_name(base, checked) || checked.find('/') != std::string::npos) {
                    throw Error("invalid_input", "远程文件名无效：" + base, 400);
                }
                TransferItem it;
                it.name = checked;
                fs::path lp = (local_dir / fs::path(checked)).lexically_normal();
                it.local_path = lp.string();
                it.remote_path = target;
                it.size = (attrs.flags & LIBSSH2_SFTP_ATTR_SIZE) ? static_cast<uint64_t>(attrs.filesize) : 0;
                it.mtime = (attrs.flags & LIBSSH2_SFTP_ATTR_ACMODTIME) ? static_cast<int64_t>(attrs.mtime) : 0;
                items.push_back(std::move(it));
            } else {
                throw Error("invalid_input", "不支持的远程文件类型：" + target, 400);
            }
        }
        return 0;
    });
    if (items.empty()) throw Error("invalid_input", "没有可下载的文件", 400);

    std::vector<HostCredentials> chain = impl.service.host_connection_chain(s->host_id, s->hostname);
    auto job = std::make_shared<TransferJob>();
    job->id = "j" + crypto::random_hex(8);
    job->session_id = id;
    job->host_id = s->host_id;
    job->host_name = s->host_name;
    job->direction = "download";
    job->local_dir = local_dir_str;
    job->items = std::move(items);
    job->created_at = job->updated_at = now_s();
    job->chain = std::move(chain);
    {
        std::lock_guard<std::mutex> lk(impl.jobs_mu);
        impl.jobs[job->id] = job;
    }
    job->thread = std::thread([&impl, job] { impl.run_job(job); });
    try {
        impl.service.record_audit("ssh.download", "host", job->host_id, job->host_name,
                                  "SCP 批量下载 " + std::to_string(job->items.size()) + " 个文件到 " + local_dir_str);
    } catch (const std::exception&) {
    }
    std::lock_guard<std::mutex> lk(job->mu);
    return job_json_locked(*job);
}

json SshClientManager::list_transfers(const std::string& id) {
    Impl& impl = *impl_;
    (void)impl.require_session(id);
    int64_t cutoff = now_s() - 600;
    std::vector<std::shared_ptr<TransferJob>> stale;
    std::vector<std::pair<std::string, std::shared_ptr<TransferJob>>> snapshot;
    {
        std::lock_guard<std::mutex> lk(impl.jobs_mu);
        for (auto& kv : impl.jobs) {
            if (kv.second->session_id == id) snapshot.emplace_back(kv.first, kv.second);
        }
    }
    json arr = json::array();
    for (auto& kv : snapshot) {
        auto& j = kv.second;
        bool finished = false;
        int64_t updated = 0;
        {
            std::lock_guard<std::mutex> lk(j->mu);
            finished = j->finished;
            updated = j->updated_at;
            arr.push_back(job_json_locked(*j));
        }
        if (finished && updated < cutoff) stale.push_back(j);
    }
    if (!stale.empty()) {
        for (auto& j : stale) {
            {
                std::lock_guard<std::mutex> lk(j->join_mu);
                if (j->thread.joinable()) j->thread.join();
            }
        }
        std::lock_guard<std::mutex> lk(impl.jobs_mu);
        for (auto& j : stale) impl.jobs.erase(j->id);
    }
    return {{"jobs", arr}, {"now", now_s()}};
}

json SshClientManager::cancel_transfer(const std::string& id, const std::string& job_id) {
    Impl& impl = *impl_;
    (void)impl.require_session(id);
    std::shared_ptr<TransferJob> job;
    {
        std::lock_guard<std::mutex> lk(impl.jobs_mu);
        auto it = impl.jobs.find(job_id);
        if (it == impl.jobs.end() || it->second->session_id != id) {
            throw Error("transfer_not_found", "传输任务不存在", 404);
        }
        job = it->second;
    }
    job->stop = true;
    std::lock_guard<std::mutex> lk(job->mu);
    return job_json_locked(*job);
}

json SshClientManager::exec_command(int64_t host_id, const std::string& command, int timeout_ms,
                                     size_t max_output_bytes, bool use_sudo) {
    Impl& impl = *impl_;
    if (command.empty()) throw Error("invalid_input", "命令不能为空", 400);
    if (command.size() > 256 * 1024) throw Error("invalid_input", "命令过长（最多 256KB）", 400);
    if (command.find('\0') != std::string::npos) throw Error("invalid_input", "命令包含非法字符", 400);
    timeout_ms = std::clamp(timeout_ms, 500, 600000);
    max_output_bytes = std::clamp<size_t>(max_output_bytes, 1024, 4u << 20);
    const int64_t started = now_s();
    auto start_tp = std::chrono::steady_clock::now();

    std::vector<HostCredentials> chain = impl.service.host_connection_chain(host_id);
    HostRow host = chain.back().host;
    Conn conn;
    try {
        conn = open_connection(chain, impl.service, kConnectTimeoutMs);
    } catch (...) {
        for (auto& c : chain) zero_creds(c);
        throw;
    }
    for (auto& c : chain) zero_creds(c);

    std::string remote_command = command;
    std::string pending_stdin;
    bool sudo_password_given = false;
    if (use_sudo) {
        auto sudo_pw = impl.service.host_sudo_password_for_internal_use(host_id);
        if (sudo_pw && !sudo_pw->empty()) {
            if (sudo_pw->find('\n') != std::string::npos || sudo_pw->find('\r') != std::string::npos) {
                crypto::secure_zero(*sudo_pw);
                throw Error("sudo_password_invalid", "主机保存的 sudo 密码包含换行符，无法用于非交互 sudo", 409);
            }
            pending_stdin = *sudo_pw;
            pending_stdin.push_back('\n');
            sudo_password_given = true;
            crypto::secure_zero(*sudo_pw);
        }
        remote_command = (sudo_password_given ? "sudo -S -p '' -- sh -c " : "sudo -n -- sh -c ") +
                         terminal::shell_quote(command);
    }
    struct StdinZero {
        std::string& s;
        ~StdinZero() { crypto::secure_zero(s); }
    } stdin_zero{pending_stdin};

    LIBSSH2_CHANNEL* ch = nullptr;
    std::string out;
    std::string err;
    bool out_trunc = false;
    bool err_trunc = false;
    bool timed_out = false;
    bool transport_error = false;
    bool cleaned = false;
    std::string transport_msg;
    int exit_code = -1;

    auto cleanup = [&]() {
        if (cleaned) return;
        cleaned = true;
        if (conn.session) {
            libssh2_session_set_blocking(conn.session, 1);
            libssh2_session_set_timeout(conn.session, 1000);
        }
        if (ch) {
            if (!timed_out && !transport_error) {
                libssh2_channel_close(ch);
                libssh2_channel_wait_closed(ch);
                exit_code = libssh2_channel_get_exit_status(ch);
            } else {
                libssh2_channel_close(ch);
            }
            libssh2_channel_free(ch);
            ch = nullptr;
        }
        close_conn(conn);
    };

    try {
        ch = libssh2_channel_open_session(conn.session);
        if (!ch) throw Error("ssh_error", "无法打开 SSH 会话通道：" + ssh_error_text(conn.session), 502);
        int rc = libssh2_channel_exec(ch, remote_command.c_str());
        if (rc != 0) throw Error("ssh_error", "无法在远程主机执行命令：" + ssh_error_text(conn.session), 502);

        libssh2_session_set_blocking(conn.session, 0);
        libssh2_session_set_timeout(conn.session, 0);
        std::vector<char> buf(32 * 1024);
        const auto deadline = start_tp + std::chrono::milliseconds(timeout_ms);
        bool eof = false;
        int drain = 0;
        bool stdin_eof_sent = !use_sudo;
        while (true) {
            if (std::chrono::steady_clock::now() >= deadline) {
                timed_out = true;
                break;
            }
            short wait_ev = kPollIn;
            if (use_sudo && (!pending_stdin.empty() || !stdin_eof_sent)) wait_ev |= kPollOut;
            if (conn.sock != kInvalidSocket) wait_socket(conn.sock, wait_ev, 10);
            else std::this_thread::sleep_for(std::chrono::milliseconds(10));

            if (use_sudo && (!pending_stdin.empty() || !stdin_eof_sent)) {
                if (!pending_stdin.empty()) {
                    for (int i = 0; i < 8; ++i) {
                        ssize_t n = libssh2_channel_write_ex(ch, 0, pending_stdin.data(), pending_stdin.size());
                        if (n > 0) {
                            pending_stdin.erase(0, static_cast<size_t>(n));
                            if (pending_stdin.empty()) {
                                crypto::secure_zero(pending_stdin);
                                continue;
                            }
                        } else if (n == LIBSSH2_ERROR_EAGAIN) {
                            break;
                        } else {
                            pending_stdin.clear();
                            break;
                        }
                    }
                }
                if (pending_stdin.empty() && !stdin_eof_sent) {
                    int erc = libssh2_channel_send_eof(ch);
                    if (erc == 0 || erc != LIBSSH2_ERROR_EAGAIN) stdin_eof_sent = true;
                }
            }

            for (int stream = 0; stream < 2 && !transport_error; ++stream) {
                std::string& target = stream == 0 ? out : err;
                bool& truncated = stream == 0 ? out_trunc : err_trunc;
                for (int i = 0; i < 8; ++i) {
                    ssize_t n = libssh2_channel_read_ex(ch, stream == 0 ? 0 : SSH_EXTENDED_DATA_STDERR, buf.data(), buf.size());
                    if (n > 0) {
                        if (target.size() < max_output_bytes) {
                            size_t room = max_output_bytes - target.size();
                            target.append(buf.data(), std::min(static_cast<size_t>(n), room));
                            if (static_cast<size_t>(n) > room) truncated = true;
                        } else {
                            truncated = true;
                        }
                        continue;
                    }
                    if (n == 0) break;
                    if (n == LIBSSH2_ERROR_EAGAIN) break;
                    transport_error = true;
                    transport_msg = ssh_error_text(conn.session);
                    break;
                }
            }
            if (transport_error) break;
            if (libssh2_channel_eof(ch)) {
                eof = true;
                if (++drain >= 2) break; // drain a couple more rounds for buffered data
            }
        }
        if (eof && !timed_out && !transport_error) {
            // A final drain ensures no buffered bytes are lost.
            for (int stream = 0; stream < 2; ++stream) {
                std::string& target = stream == 0 ? out : err;
                bool& truncated = stream == 0 ? out_trunc : err_trunc;
                for (int i = 0; i < 16; ++i) {
                    ssize_t n = libssh2_channel_read_ex(ch, stream == 0 ? 0 : SSH_EXTENDED_DATA_STDERR, buf.data(), buf.size());
                    if (n > 0) {
                        if (target.size() < max_output_bytes) {
                            size_t room = max_output_bytes - target.size();
                            target.append(buf.data(), std::min(static_cast<size_t>(n), room));
                            if (static_cast<size_t>(n) > room) truncated = true;
                        } else {
                            truncated = true;
                        }
                        continue;
                    }
                    break;
                }
            }
        }
    } catch (...) {
        cleanup();
        throw;
    }
    cleanup();
    if (transport_error) throw Error("ssh_error", "SSH 命令执行中断：" + transport_msg, 502);
    if (use_sudo && !sudo_password_given && !timed_out && exit_code != 0) {
        std::string lower_err = err;
        for (char& c : lower_err) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (lower_err.find("password is required") != std::string::npos) {
            throw Error("sudo_password_required",
                        "远程主机的 sudo 需要密码，但未为该主机配置 sudo 密码；请在「远程主机」编辑中设置 sudo 密码，或为账号配置 NOPASSWD",
                        409);
        }
    }
    json result;
    result["host_id"] = host.id;
    result["host_name"] = host.name;
    result["stdout"] = out;
    result["stderr"] = err;
    result["exit_code"] = timed_out ? json(nullptr) : json(exit_code);
    result["timed_out"] = timed_out;
    result["truncated"] = out_trunc || err_trunc;
    result["sudo"] = use_sudo;
    result["duration_ms"] = static_cast<int64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start_tp).count());
    (void)started;
    return result;
}

json SshClientManager::scp_upload_file(int64_t host_id, const std::string& local_path,
                                       const std::string& remote_path) {
    Impl& impl = *impl_;
    if (host_id <= 0) throw Error("invalid_input", "host_id 必须为正整数", 400);
    if (local_path.empty() || local_path.size() > 4096 || remote_path.empty() || remote_path.size() > 4096) {
        throw Error("invalid_input", "本地或远程路径无效（长度需为 1–4096 字节）", 400);
    }
    for (unsigned char c : local_path) {
        if (c < 0x20 || c == 0x7f) throw Error("invalid_input", "本地路径包含控制字符", 400);
    }
    for (unsigned char c : remote_path) {
        if (c < 0x20 || c == 0x7f) throw Error("invalid_input", "远程路径包含控制字符", 400);
    }
    if (local_path.back() == '/' || local_path.back() == '\\') {
        throw Error("invalid_input", "本地路径必须为文件路径", 400);
    }
    fs::path lp(local_path);
    if (!lp.is_absolute()) throw Error("invalid_input", "本地路径必须为绝对路径", 400);
    lp = lp.lexically_normal();
    std::error_code ec;
    auto lst = fs::symlink_status(lp, ec);
    if (ec || lst.type() == fs::file_type::not_found) {
        throw Error("local_path_error", "本地文件不存在：" + lp.string(), 404);
    }
    if (fs::is_symlink(lst)) throw Error("local_path_error", "不支持上传符号链接：" + lp.string(), 400);
    if (!fs::is_regular_file(lst)) throw Error("local_path_error", "只能上传普通文件：" + lp.string(), 400);
    if (remote_path.front() != '/' || remote_path.back() == '/' || remote_path.back() == '\\') {
        throw Error("invalid_input", "远程目标必须为绝对文件路径", 400);
    }
    const std::string rp = normalize_remote("/", remote_path);
    if (rp.empty() || rp == "/") throw Error("invalid_input", "远程目标必须为文件路径", 400);

    const auto start_tp = std::chrono::steady_clock::now();
    std::vector<HostCredentials> chain = impl.service.host_connection_chain(host_id);
    HostRow host = chain.back().host;
    Conn conn;
    try {
        conn = open_connection(chain, impl.service, kConnectTimeoutMs);
    } catch (...) {
        for (auto& c : chain) zero_creds(c);
        throw;
    }
    for (auto& c : chain) zero_creds(c);

    LIBSSH2_SFTP* sftp = nullptr;
    auto cleanup = [&]() {
        if (sftp) {
            libssh2_sftp_shutdown(sftp);
            sftp = nullptr;
        }
        close_conn(conn);
    };
    try {
        sftp = libssh2_sftp_init(conn.session);
        if (!sftp) throw Error("sftp_error", "无法启动 SFTP 子系统：" + ssh_error_text(conn.session), 502);
        TransferJob job;
        job.direction = "upload";
        job.host_id = host.id;
        job.host_name = host.name;
        job.remote_dir = parent_remote(rp);
        TransferItem item;
        item.name = basename_remote(rp);
        item.local_path = lp.string();
        item.remote_path = rp;
        item.mode = 0644;
        item.mtime = now_s();
        item.status = "running";
        job.items.push_back(item);
        std::string err;
        bool canceled = false;
        if (!impl.do_upload(conn.session, sftp, job, job.items[0], err, canceled)) {
            throw Error("ssh_error", err.empty() ? "SCP 上传失败" : err, 502);
        }
        const uint64_t size = job.items[0].size;
        cleanup();
        json out;
        out["host_id"] = host.id;
        out["host_name"] = host.name;
        out["direction"] = "upload";
        out["local_path"] = lp.string();
        out["remote_path"] = rp;
        out["size"] = size;
        out["bytes_transferred"] = size;
        out["duration_ms"] = static_cast<int64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start_tp).count());
        return out;
    } catch (...) {
        cleanup();
        throw;
    }
}

json SshClientManager::scp_download_file(int64_t host_id, const std::string& remote_path,
                                         const std::string& local_path) {
    Impl& impl = *impl_;
    if (host_id <= 0) throw Error("invalid_input", "host_id 必须为正整数", 400);
    if (local_path.empty() || local_path.size() > 4096 || remote_path.empty() || remote_path.size() > 4096) {
        throw Error("invalid_input", "本地或远程路径无效（长度需为 1–4096 字节）", 400);
    }
    for (unsigned char c : local_path) {
        if (c < 0x20 || c == 0x7f) throw Error("invalid_input", "本地路径包含控制字符", 400);
    }
    for (unsigned char c : remote_path) {
        if (c < 0x20 || c == 0x7f) throw Error("invalid_input", "远程路径包含控制字符", 400);
    }
    if (local_path.back() == '/' || local_path.back() == '\\') {
        throw Error("invalid_input", "本地目标必须为文件路径", 400);
    }
    if (remote_path.front() != '/' || remote_path.back() == '/' || remote_path.back() == '\\') {
        throw Error("invalid_input", "远程源必须为绝对文件路径", 400);
    }
    const std::string rp = normalize_remote("/", remote_path);
    if (rp.empty() || rp == "/") throw Error("invalid_input", "远程源必须为文件路径", 400);
    fs::path lp(local_path);
    if (!lp.is_absolute()) throw Error("invalid_input", "本地路径必须为绝对路径", 400);
    lp = lp.lexically_normal();
    std::error_code ec;
    auto lst = fs::symlink_status(lp, ec);
    if (!ec) {
        if (fs::is_symlink(lst)) throw Error("local_path_error", "目标路径是符号链接，拒绝写入：" + lp.string(), 400);
        if (fs::is_directory(lst)) throw Error("local_path_error", "目标路径是目录：" + lp.string(), 400);
    }

    const auto start_tp = std::chrono::steady_clock::now();
    std::vector<HostCredentials> chain = impl.service.host_connection_chain(host_id);
    HostRow host = chain.back().host;
    Conn conn;
    try {
        conn = open_connection(chain, impl.service, kConnectTimeoutMs);
    } catch (...) {
        for (auto& c : chain) zero_creds(c);
        throw;
    }
    for (auto& c : chain) zero_creds(c);

    auto cleanup = [&]() { close_conn(conn); };
    try {
        TransferJob job;
        job.direction = "download";
        job.host_id = host.id;
        job.host_name = host.name;
        job.local_dir = lp.parent_path().string();
        TransferItem item;
        item.name = lp.filename().string();
        item.local_path = lp.string();
        item.remote_path = rp;
        item.mtime = now_s();
        item.status = "running";
        job.items.push_back(item);
        std::string err;
        bool canceled = false;
        if (!impl.do_download(conn.session, job, job.items[0], err, canceled)) {
            throw Error("ssh_error", err.empty() ? "SCP 下载失败" : err, 502);
        }
        const uint64_t size = job.items[0].size;
        cleanup();
        json out;
        out["host_id"] = host.id;
        out["host_name"] = host.name;
        out["direction"] = "download";
        out["local_path"] = lp.string();
        out["remote_path"] = rp;
        out["size"] = size;
        out["bytes_transferred"] = size;
        out["duration_ms"] = static_cast<int64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start_tp).count());
        return out;
    } catch (...) {
        cleanup();
        throw;
    }
}

json SshClientManager::list_local(const std::string& path) {
    return impl_->list_local(path);
}
json SshClientManager::start_port_forward(const json& rule) {
    Impl& impl = *impl_;
    if (!rule.is_object()) throw Error("invalid_input", "端口映射参数必须为 JSON 对象", 400);
    if (!rule.contains("id") || !rule["id"].is_number_integer()) throw Error("invalid_input", "缺少端口映射 ID", 400);
    if (!rule.contains("via_host_id") || !rule["via_host_id"].is_number_integer()) {
        throw Error("invalid_input", "缺少 SSH 主机 ID", 400);
    }
    if (!rule.contains("local_port") || !rule["local_port"].is_number_integer() ||
        !rule.contains("remote_port") || !rule["remote_port"].is_number_integer()) {
        throw Error("invalid_input", "缺少端口参数", 400);
    }
    int64_t id = rule["id"].get<int64_t>();
    int64_t via_host_id = rule["via_host_id"].get<int64_t>();
    int local_port = rule["local_port"].get<int>();
    int remote_port = rule["remote_port"].get<int>();
    std::string remote_host = rule.value("remote_host", "");
    std::string name = rule.value("name", "");
    if (id <= 0 || via_host_id <= 0) throw Error("invalid_input", "端口映射参数无效", 400);
    if (local_port < 1 || local_port > 65535 || remote_port < 1 || remote_port > 65535) {
        throw Error("invalid_input", "端口需在 1 到 65535 之间", 400);
    }
    if (remote_host.empty()) throw Error("invalid_input", "缺少目标主机地址", 400);

    {
        std::lock_guard<std::mutex> lk(impl.forwards_mu);
        auto it = impl.forwards.find(id);
        if (it != impl.forwards.end()) return impl.forward_status_json(*it->second);
    }

    // Validate credentials and connectivity before opening the local listener.
    {
        std::vector<HostCredentials> chain = impl.service.host_connection_chain(via_host_id);
        Conn test_conn;
        try {
            test_conn = open_connection(chain, impl.service, kConnectTimeoutMs);
        } catch (...) {
            for (auto& c : chain) zero_creds(c);
            throw;
        }
        for (auto& c : chain) zero_creds(c);
        close_conn(test_conn);
    }

    ensure_net_init();
    SocketFd lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (lfd == kInvalidSocket) throw Error("forward_listen_failed", "无法创建本地监听套接字", 502);
    int one = 1;
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<unsigned short>(local_port));
    bool bound = ::bind(lfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0 && ::listen(lfd, 16) == 0;
    if (!bound) {
#ifdef _WIN32
        int err = WSAGetLastError();
        close_socket(lfd);
        throw Error("forward_port_in_use", "无法监听本地端口 127.0.0.1:" + std::to_string(local_port) + "（可能已被其他程序占用，错误码 " + std::to_string(err) + "）", 409);
#else
        int err = errno;
        close_socket(lfd);
        throw Error("forward_port_in_use",
                    "无法监听本地端口 127.0.0.1:" + std::to_string(local_port) + "（可能已被其他程序占用：" + std::strerror(err) + "）",
                    409);
#endif
    }
    set_nonblocking(lfd, true);

    auto rt = std::make_shared<ForwardRuntime>();
    rt->id = id;
    rt->name = name;
    rt->via_host_id = via_host_id;
    rt->local_port = local_port;
    rt->remote_host = remote_host;
    rt->remote_port = remote_port;
    rt->persistent = rule.value("auto_start", false);
    rt->listen_fd = lfd;
    rt->started_at = now_s();
    {
        std::lock_guard<std::mutex> lk(impl.forwards_mu);
        auto it = impl.forwards.find(id);
        if (it != impl.forwards.end()) {
            close_socket(lfd);
            return impl.forward_status_json(*it->second);
        }
        impl.forwards[id] = rt;
    }
    try {
        rt->accept_thread = std::thread([&impl, rt] { impl.accept_forward_clients(rt); });
    } catch (const std::exception& e) {
        {
            std::lock_guard<std::mutex> lk(impl.forwards_mu);
            impl.forwards.erase(id);
        }
        close_socket(lfd);
        rt->listen_fd = kInvalidSocket;
        throw Error("internal", std::string("无法启动端口映射线程：") + e.what(), 500);
    }
    return impl.forward_status_json(*rt);
}

json SshClientManager::stop_port_forward(int64_t id) {
    Impl& impl = *impl_;
    std::shared_ptr<ForwardRuntime> rt;
    {
        std::lock_guard<std::mutex> lk(impl.forwards_mu);
        auto it = impl.forwards.find(id);
        if (it == impl.forwards.end()) {
            std::string err;
            auto eit = impl.forward_supervisor_errors.find(id);
            if (eit != impl.forward_supervisor_errors.end()) err = eit->second;
            impl.forward_supervisor_errors.erase(id);
            return Impl::stopped_forward_json(id, err);
        }
        rt = it->second;
        impl.forwards.erase(it);
        impl.forward_supervisor_errors.erase(id);
    }
    impl.stop_forward_runtime(rt);
    json out = impl.forward_status_json(*rt);
    out["running"] = false;
    return out;
}

json SshClientManager::forward_status(int64_t id) {
    Impl& impl = *impl_;
    std::lock_guard<std::mutex> lk(impl.forwards_mu);
    auto it = impl.forwards.find(id);
    if (it == impl.forwards.end()) {
        std::string err;
        auto eit = impl.forward_supervisor_errors.find(id);
        if (eit != impl.forward_supervisor_errors.end()) err = eit->second;
        return Impl::stopped_forward_json(id, err);
    }
    return impl.forward_status_json(*it->second);
}

json SshClientManager::ensure_ephemeral_tunnel(int64_t key, int64_t via_host_id, const std::string& remote_host, int remote_port) {
    Impl& impl = *impl_;
    if (key >= 0) throw Error("invalid_input", "内部隧道标识无效", 400);
    if (via_host_id <= 0) throw Error("invalid_input", "缺少跳板机主机 ID", 400);
    if (remote_host.empty()) throw Error("invalid_input", "缺少集群服务地址", 400);
    if (remote_port < 1 || remote_port > 65535) throw Error("invalid_input", "集群服务端口无效", 400);

    {
        std::lock_guard<std::mutex> lk(impl.forwards_mu);
        auto it = impl.forwards.find(key);
        if (it != impl.forwards.end()) {
            auto& rt = *it->second;
            if (!rt.stop.load() && rt.via_host_id == via_host_id && rt.remote_host == remote_host && rt.remote_port == remote_port) {
                return json{{"tunnel_id", key}, {"local_port", rt.local_port}, {"running", true}};
            }
        }
    }
    stop_ephemeral_tunnel(key);

    // Validate the jump host credentials/connectivity before opening the local listener.
    {
        std::vector<HostCredentials> chain = impl.service.host_connection_chain(via_host_id);
        Conn test_conn;
        try {
            test_conn = open_connection(chain, impl.service, kConnectTimeoutMs);
        } catch (...) {
            for (auto& c : chain) zero_creds(c);
            throw;
        }
        for (auto& c : chain) zero_creds(c);
        close_conn(test_conn);
    }

    ensure_net_init();
    SocketFd lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (lfd == kInvalidSocket) throw Error("forward_listen_failed", "无法创建本地监听套接字", 502);
    int one = 1;
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(lfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(lfd, 16) != 0) {
#ifdef _WIN32
        const int err = WSAGetLastError();
#else
        const int err = errno;
#endif
        close_socket(lfd);
        throw Error("forward_listen_failed", "无法打开集群跳板隧道的本地监听端口（错误码 " + std::to_string(err) + "）", 502);
    }
    socklen_t alen = sizeof(addr);
    if (::getsockname(lfd, reinterpret_cast<struct sockaddr*>(&addr), &alen) != 0) {
        close_socket(lfd);
        throw Error("forward_listen_failed", "无法获取集群跳板隧道本地端口", 502);
    }
    const int local_port = static_cast<int>(ntohs(addr.sin_port));
    set_nonblocking(lfd, true);

    auto rt = std::make_shared<ForwardRuntime>();
    rt->id = key;
    rt->name = "cluster-jump";
    rt->via_host_id = via_host_id;
    rt->local_port = local_port;
    rt->remote_host = remote_host;
    rt->remote_port = remote_port;
    rt->listen_fd = lfd;
    rt->started_at = now_s();
    {
        std::lock_guard<std::mutex> lk(impl.forwards_mu);
        auto it = impl.forwards.find(key);
        if (it != impl.forwards.end()) {
            close_socket(lfd);
            return json{{"tunnel_id", key}, {"local_port", it->second->local_port}, {"running", !it->second->stop.load()}};
        }
        impl.forwards[key] = rt;
    }
    try {
        rt->accept_thread = std::thread([&impl, rt] { impl.accept_forward_clients(rt); });
    } catch (const std::exception& e) {
        {
            std::lock_guard<std::mutex> lk(impl.forwards_mu);
            impl.forwards.erase(key);
        }
        close_socket(lfd);
        rt->listen_fd = kInvalidSocket;
        throw Error("internal", std::string("无法启动集群跳板隧道线程：") + e.what(), 500);
    }
    return json{{"tunnel_id", key}, {"local_port", local_port}, {"running", true}};
}

void SshClientManager::stop_ephemeral_tunnel(int64_t key) {
    Impl& impl = *impl_;
    if (key >= 0) return;
    std::shared_ptr<ForwardRuntime> rt;
    {
        std::lock_guard<std::mutex> lk(impl.forwards_mu);
        auto it = impl.forwards.find(key);
        if (it == impl.forwards.end()) return;
        rt = it->second;
        impl.forwards.erase(it);
    }
    impl.stop_forward_runtime(rt);
}

void SshClientManager::stop_all_forwards() {
    if (impl_) impl_->stop_all_forwards_impl();
}

void SshClientManager::stop_forwards_for_host(int64_t via_host_id) {
    if (impl_) impl_->stop_forwards_for_host_impl(via_host_id);
}

} // namespace keybox::sshclient
