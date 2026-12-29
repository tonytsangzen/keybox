#include "proxy.h"

#include "netprobe.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <optional>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <CFNetwork/CFNetwork.h>
#endif

namespace keybox {

namespace {

std::string lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string trim_copy(std::string s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

std::string strip_brackets(std::string host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
    return host;
}

bool ends_with(const std::string& value, const std::string& suffix) {
    return value.size() >= suffix.size() && value.compare(value.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string url_decode(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            const int hi = hex(s[i + 1]);
            const int lo = hex(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

bool parse_proxy_url(const std::string& raw, ProxyEndpoint& out) {
    std::string value = trim_copy(raw);
    if (value.empty()) return false;
    const size_t scheme_pos = value.find("://");
    std::string scheme;
    std::string rest;
    if (scheme_pos == std::string::npos) {
        scheme = "http";
        rest = value;
    } else {
        scheme = lower_copy(value.substr(0, scheme_pos));
        rest = value.substr(scheme_pos + 3);
    }
    if (scheme == "socks5" || scheme == "socks5h" || scheme == "socks") {
        out.type = ProxyType::Socks5;
    } else if (scheme == "socks4") {
        out.type = ProxyType::Socks4;
    } else if (scheme == "socks4a") {
        out.type = ProxyType::Socks4a;
    } else if (scheme == "http" || scheme == "https") {
        out.type = ProxyType::HttpConnect;
    } else {
        return false;
    }
    const size_t slash = rest.find('/');
    if (slash != std::string::npos) rest = rest.substr(0, slash);
    std::string userinfo;
    const size_t at = rest.rfind('@');
    if (at != std::string::npos) {
        userinfo = rest.substr(0, at);
        rest = rest.substr(at + 1);
    }
    if (!userinfo.empty()) {
        const size_t colon = userinfo.find(':');
        if (colon == std::string::npos) {
            out.username = url_decode(userinfo);
        } else {
            out.username = url_decode(userinfo.substr(0, colon));
            out.password = url_decode(userinfo.substr(colon + 1));
        }
    }
    std::string host;
    std::string port_str;
    if (!rest.empty() && rest.front() == '[') {
        const size_t end = rest.find(']');
        if (end == std::string::npos) return false;
        host = rest.substr(1, end - 1);
        if (end + 1 < rest.size()) {
            if (rest[end + 1] != ':') return false;
            port_str = rest.substr(end + 2);
        }
    } else {
        const size_t colon = rest.rfind(':');
        if (colon == std::string::npos) {
            host = rest;
        } else {
            host = rest.substr(0, colon);
            port_str = rest.substr(colon + 1);
        }
    }
    if (host.empty()) return false;
    int port = 0;
    if (port_str.empty()) {
        const bool is_socks = out.type == ProxyType::Socks5 || out.type == ProxyType::Socks4 ||
                              out.type == ProxyType::Socks4a;
        port = is_socks ? 1080 : 8080;
    } else {
        try {
            size_t used = 0;
            port = std::stoi(port_str, &used);
            if (used != port_str.size()) return false;
        } catch (...) {
            return false;
        }
    }
    if (port < 1 || port > 65535) return false;
    out.host = host;
    out.port = port;
    return true;
}

void append_exception_list(std::vector<std::string>& out, const std::string& raw) {
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t next = raw.find_first_of(", ", pos);
        if (next == std::string::npos) next = raw.size();
        std::string item = trim_copy(raw.substr(pos, next - pos));
        if (!item.empty()) out.push_back(std::move(item));
        pos = next + 1;
    }
}

void append_env_exceptions(std::vector<std::string>& out) {
    for (const char* key : {"NO_PROXY", "no_proxy"}) {
        if (const char* value = std::getenv(key); value && *value) append_exception_list(out, value);
    }
}

bool ipv4_in_cidr(const std::string& host, const std::string& raw_cidr) {
    const size_t slash = raw_cidr.find('/');
    if (slash == std::string::npos) return false;
    std::string base = raw_cidr.substr(0, slash);
    int prefix = 0;
    try {
        size_t used = 0;
        prefix = std::stoi(raw_cidr.substr(slash + 1), &used);
        if (used != raw_cidr.size() - slash - 1) return false;
    } catch (...) {
        return false;
    }
    if (prefix < 0 || prefix > 32) return false;
    int dots = static_cast<int>(std::count(base.begin(), base.end(), '.'));
    while (dots < 3) {
        base += ".0";
        ++dots;
    }
#ifdef _WIN32
    struct in_addr a4 {};
    struct in_addr n4 {};
    if (inet_pton(AF_INET, host.c_str(), &a4) != 1) return false;
    if (inet_pton(AF_INET, base.c_str(), &n4) != 1) return false;
    uint32_t h = ntohl(a4.s_addr);
    uint32_t n = ntohl(n4.s_addr);
#else
    in_addr a4{};
    in_addr n4{};
    if (inet_pton(AF_INET, host.c_str(), &a4) != 1) return false;
    if (inet_pton(AF_INET, base.c_str(), &n4) != 1) return false;
    uint32_t h = ntohl(a4.s_addr);
    uint32_t n = ntohl(n4.s_addr);
#endif
    const uint32_t mask = prefix == 0 ? 0u : (0xffffffffu << (32 - prefix));
    return (h & mask) == (n & mask);
}

bool host_matches_pattern(const std::string& host, const std::string& raw_pattern) {
    const std::string pattern = lower_copy(trim_copy(raw_pattern));
    if (pattern.empty()) return false;
    if (pattern == "*") return true;
    if (pattern.find('/') != std::string::npos) return ipv4_in_cidr(host, pattern);
    if (pattern.rfind("*.", 0) == 0) {
        const std::string suffix = pattern.substr(1); // ".local"
        return ends_with(host, suffix);
    }
    if (pattern.front() == '.') return ends_with(host, pattern);
    if (pattern.front() == '*') return ends_with(host, pattern.substr(1));
    if (pattern.back() == '*') return host.rfind(pattern.substr(0, pattern.size() - 1), 0) == 0;
    return host == pattern;
}

#ifndef __APPLE__
bool parse_env_proxy(std::string& url_out) {
    for (const char* key : {"ALL_PROXY", "all_proxy", "SOCKS5_PROXY", "socks5_proxy", "HTTPS_PROXY", "https_proxy",
                            "HTTP_PROXY", "http_proxy"}) {
        if (const char* value = std::getenv(key); value && *value) {
            url_out = value;
            return true;
        }
    }
    return false;
}
#endif

ProxySettings cached_system_proxy() {
    static std::mutex mu;
    static ProxySettings cached;
    static std::chrono::steady_clock::time_point expires{};
    std::lock_guard<std::mutex> lk(mu);
    const auto now = std::chrono::steady_clock::now();
    if (expires > now) return cached;
    ProxySettings fresh;
#ifdef __APPLE__
    CFDictionaryRef dict = CFNetworkCopySystemProxySettings();
    if (dict) {
        auto get_bool = [&](CFStringRef key) -> bool {
            CFTypeRef v = CFDictionaryGetValue(dict, key);
            return v && CFGetTypeID(v) == CFBooleanGetTypeID() && CFBooleanGetValue(static_cast<CFBooleanRef>(v));
        };
        auto get_string = [&](CFStringRef key) -> std::string {
            CFTypeRef v = CFDictionaryGetValue(dict, key);
            if (!v || CFGetTypeID(v) != CFStringGetTypeID()) return {};
            char buf[512];
            if (!CFStringGetCString(static_cast<CFStringRef>(v), buf, sizeof(buf), kCFStringEncodingUTF8)) return {};
            return buf;
        };
        auto get_int = [&](CFStringRef key) -> int {
            CFTypeRef v = CFDictionaryGetValue(dict, key);
            if (!v || CFGetTypeID(v) != CFNumberGetTypeID()) return 0;
            int value = 0;
            CFNumberGetValue(static_cast<CFNumberRef>(v), kCFNumberIntType, &value);
            return value;
        };
        const bool socks_on = get_bool(kCFNetworkProxiesSOCKSEnable);
        const std::string socks_host = get_string(kCFNetworkProxiesSOCKSProxy);
        const int socks_port = get_int(kCFNetworkProxiesSOCKSPort);
        const bool https_on = get_bool(kCFNetworkProxiesHTTPSEnable);
        const std::string https_host = get_string(kCFNetworkProxiesHTTPSProxy);
        const int https_port = get_int(kCFNetworkProxiesHTTPSPort);
        const bool http_on = get_bool(kCFNetworkProxiesHTTPEnable);
        const std::string http_host = get_string(kCFNetworkProxiesHTTPProxy);
        const int http_port = get_int(kCFNetworkProxiesHTTPPort);
        if (socks_on && !socks_host.empty() && socks_port > 0 && socks_port <= 65535) {
            fresh.endpoint.type = ProxyType::Socks5;
            fresh.endpoint.host = socks_host;
            fresh.endpoint.port = socks_port;
        } else if (https_on && !https_host.empty() && https_port > 0 && https_port <= 65535) {
            fresh.endpoint.type = ProxyType::HttpConnect;
            fresh.endpoint.host = https_host;
            fresh.endpoint.port = https_port;
        } else if (http_on && !http_host.empty() && http_port > 0 && http_port <= 65535) {
            fresh.endpoint.type = ProxyType::HttpConnect;
            fresh.endpoint.host = http_host;
            fresh.endpoint.port = http_port;
        }
        if (CFTypeRef ex = CFDictionaryGetValue(dict, kCFNetworkProxiesExceptionsList);
            ex && CFGetTypeID(ex) == CFArrayGetTypeID()) {
            const auto arr = static_cast<CFArrayRef>(ex);
            const CFIndex n = CFArrayGetCount(arr);
            for (CFIndex i = 0; i < n; ++i) {
                CFTypeRef item = CFArrayGetValueAtIndex(arr, i);
                if (!item || CFGetTypeID(item) != CFStringGetTypeID()) continue;
                char buf[512];
                if (CFStringGetCString(static_cast<CFStringRef>(item), buf, sizeof(buf), kCFStringEncodingUTF8)) {
                    fresh.exceptions.push_back(buf);
                }
            }
        }
        CFRelease(dict);
    }
#else
    std::string url;
    if (parse_env_proxy(url)) {
        ProxyEndpoint ep;
        if (parse_proxy_url(url, ep)) fresh.endpoint = ep;
    }
#endif
    cached = fresh;
    expires = now + std::chrono::seconds(2);
    return cached;
}

#ifdef _WIN32
using Sock = SOCKET;
using SockLen = int;
constexpr Sock kBadSock = INVALID_SOCKET;
void close_sock(Sock fd) {
    if (fd != INVALID_SOCKET) ::closesocket(fd);
}
void ensure_net() {
    static std::once_flag once;
    std::call_once(once, [] {
        WSADATA w{};
        WSAStartup(MAKEWORD(2, 2), &w);
    });
}
bool set_nonblocking(Sock fd, bool on) {
    u_long v = on ? 1 : 0;
    return ioctlsocket(fd, FIONBIO, &v) == 0;
}
int poll_one(Sock fd, bool writable, int timeout_ms) {
    WSAPOLLFD pfd{};
    pfd.fd = fd;
    pfd.events = writable ? POLLWRNORM : POLLRDNORM;
    return WSAPoll(&pfd, 1, timeout_ms);
}
#else
using Sock = int;
using SockLen = socklen_t;
constexpr Sock kBadSock = -1;
void close_sock(Sock fd) {
    if (fd >= 0) ::close(fd);
}
void ensure_net() {}
bool set_nonblocking(Sock fd, bool on) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    flags = on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    return ::fcntl(fd, F_SETFL, flags) == 0;
}
int poll_one(Sock fd, bool writable, int timeout_ms) {
    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = writable ? POLLOUT : POLLIN;
    return ::poll(&pfd, 1, timeout_ms);
}
void set_sock_opts(Sock fd) {
    int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
#ifdef SO_NOSIGPIPE
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, reinterpret_cast<const char*>(&one), sizeof(one));
#endif
}
#endif

int remaining_ms(const std::chrono::steady_clock::time_point& deadline) {
    return static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count());
}

bool wait_ready(Sock fd, bool writable, const std::chrono::steady_clock::time_point& deadline,
                const std::atomic<bool>* cancelled) {
    for (;;) {
        if (cancelled && cancelled->load()) return false;
        const int remain = remaining_ms(deadline);
        if (remain <= 0) return false;
        const int pr = poll_one(fd, writable, std::min(remain, 100));
        if (pr > 0) return true;
        if (pr < 0) {
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            return false;
        }
    }
}

bool send_all(Sock fd, const void* data, size_t len, const std::chrono::steady_clock::time_point& deadline,
              const std::atomic<bool>* cancelled) {
    const auto* p = static_cast<const uint8_t*>(data);
    size_t off = 0;
    while (off < len) {
        if (cancelled && cancelled->load()) return false;
#ifdef _WIN32
        const int n = ::send(fd, reinterpret_cast<const char*>(p + off), static_cast<int>(len - off), 0);
        const bool would_block = n < 0 && WSAGetLastError() == WSAEWOULDBLOCK;
#else
        const ssize_t n = ::send(fd, p + off, len - off, 0);
        const bool would_block = n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
#endif
        if (n > 0) {
            off += static_cast<size_t>(n);
            continue;
        }
        if (would_block) {
            if (!wait_ready(fd, true, deadline, cancelled)) return false;
            continue;
        }
#ifdef _WIN32
        if (n < 0 && WSAGetLastError() == WSAEINTR) continue;
#else
        if (n < 0 && errno == EINTR) continue;
#endif
        return false;
    }
    return true;
}

// Returns >0 bytes read, 0 on EOF, -1 on failure/timeout.
int recv_some(Sock fd, void* data, size_t max_len, const std::chrono::steady_clock::time_point& deadline,
              const std::atomic<bool>* cancelled) {
    for (;;) {
        if (cancelled && cancelled->load()) return -1;
#ifdef _WIN32
        const int n = ::recv(fd, reinterpret_cast<char*>(data), static_cast<int>(max_len), 0);
        const bool would_block = n < 0 && WSAGetLastError() == WSAEWOULDBLOCK;
#else
        const ssize_t n = ::recv(fd, data, max_len, 0);
        const bool would_block = n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
#endif
        if (n > 0) return static_cast<int>(n);
        if (n == 0) return 0;
        if (would_block) {
            if (!wait_ready(fd, false, deadline, cancelled)) return -1;
            continue;
        }
#ifdef _WIN32
        if (WSAGetLastError() == WSAEINTR) continue;
#else
        if (errno == EINTR) continue;
#endif
        return -1;
    }
}

bool recv_exact(Sock fd, void* data, size_t len, const std::chrono::steady_clock::time_point& deadline,
                const std::atomic<bool>* cancelled) {
    auto* p = static_cast<uint8_t*>(data);
    size_t off = 0;
    while (off < len) {
        const int n = recv_some(fd, p + off, len - off, deadline, cancelled);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

Sock connect_raw(const std::string& host, int port, const std::chrono::steady_clock::time_point& deadline,
                 const std::atomic<bool>* cancelled, bool& timed_out) {
    ensure_net();
    timed_out = false;
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    const std::string port_str = std::to_string(port);
    if (::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) return kBadSock;
    Sock found = kBadSock;
    for (struct addrinfo* ai = res; ai && found == kBadSock; ai = ai->ai_next) {
        if (cancelled && cancelled->load()) break;
        Sock fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd == kBadSock) continue;
        set_nonblocking(fd, true);
        int rc = ::connect(fd, ai->ai_addr, static_cast<SockLen>(ai->ai_addrlen));
        bool connected = rc == 0;
        bool in_progress = false;
#ifdef _WIN32
        if (!connected && rc == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) in_progress = true;
#else
        if (!connected && rc != 0 && errno == EINPROGRESS) in_progress = true;
#endif
        if (in_progress) {
            if (wait_ready(fd, true, deadline, cancelled)) {
                int so_error = 0;
                SockLen len = sizeof(so_error);
                ::getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_error), &len);
                connected = so_error == 0;
            } else if (remaining_ms(deadline) <= 0) {
                timed_out = true;
            }
        }
        if (connected && !(cancelled && cancelled->load())) {
            found = fd;
            break;
        }
        close_sock(fd);
    }
    ::freeaddrinfo(res);
    return found;
}

#ifndef _WIN32
void close_raw(int fd) {
    if (fd >= 0) ::close(fd);
}
#else
void close_raw(SOCKET fd) {
    if (fd != INVALID_SOCKET) ::closesocket(fd);
}
#endif

} // namespace

std::string ProxyEndpoint::type_label() const {
    switch (type) {
        case ProxyType::Socks5: return "socks5";
        case ProxyType::Socks4: return "socks4";
        case ProxyType::Socks4a: return "socks4a";
        case ProxyType::HttpConnect: return "http";
        default: return "none";
    }
}

ProxySettings detect_system_proxy() {
    ProxySettings out;
    std::vector<std::string> env_exceptions;
    append_env_exceptions(env_exceptions);
    const char* override_url = std::getenv("KEYBOX_PROXY_URL");
    if (override_url && *override_url) {
        const std::string value = lower_copy(trim_copy(override_url));
        if (value != "0" && value != "off" && value != "none" && value != "direct") {
            ProxyEndpoint ep;
            if (parse_proxy_url(override_url, ep)) out.endpoint = ep;
        }
        out.exceptions = std::move(env_exceptions);
        return out;
    }
    const char* mode = std::getenv("KEYBOX_SYSTEM_PROXY");
    if (mode && trim_copy(mode) == "0") {
        out.exceptions = std::move(env_exceptions);
        return out;
    }
    ProxySettings system = cached_system_proxy();
    out.endpoint = system.endpoint;
    out.exceptions = std::move(system.exceptions);
    for (auto& item : env_exceptions) out.exceptions.push_back(std::move(item));
    return out;
}

bool proxy_bypasses_host(const ProxySettings& settings, const std::string& host, bool skip_local_networks) {
    std::string target = lower_copy(trim_copy(strip_brackets(host)));
    if (target.size() > 1 && target.back() == '.') target.pop_back();
    if (target.empty()) return true;
    if (target == "localhost" || target == "::1" || target == "0.0.0.0" || ends_with(target, ".localhost") ||
        target.rfind("127.", 0) == 0) {
        return true;
    }
    for (const auto& pattern : settings.exceptions) {
        if (host_matches_pattern(target, pattern)) return true;
    }
    if (skip_local_networks) {
        const auto nets = local_ipv4_networks();
        if (ip_in_local_networks(target, nets) || host_in_local_networks(target, nets)) return true;
    }
    return false;
}

ProxySocket proxy_connect_target(const ProxyEndpoint& proxy, const std::string& target_host, int target_port,
                                 int timeout_ms, ProxyError& error, const std::atomic<bool>* cancelled) {
    error = ProxyError{};
    if (!proxy.valid()) {
        error.code = "proxy_unavailable";
        error.message = "代理配置无效";
        error.transient = true;
        return kInvalidProxySocket;
    }
    if (target_host.empty() || target_port < 1 || target_port > 65535) {
        error.code = "target_unreachable";
        error.message = "目标地址或端口无效";
        return kInvalidProxySocket;
    }
    if (timeout_ms < 1) timeout_ms = 1;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    bool timed_out = false;
    Sock fd = connect_raw(proxy.host, proxy.port, deadline, cancelled, timed_out);
    if (fd == kBadSock) {
        if (cancelled && cancelled->load()) {
            error.code = "cancelled";
            error.message = "连接已取消";
            error.transient = true;
            return kInvalidProxySocket;
        }
        error.code = timed_out ? "proxy_timeout" : "proxy_unavailable";
        error.message = "代理不可用（" + proxy.host + ":" + std::to_string(proxy.port) + "）" +
                        (timed_out ? "：连接超时" : "：无法连接");
        error.transient = true;
        return kInvalidProxySocket;
    }
    set_nonblocking(fd, true);
    const std::string clean_target = strip_brackets(trim_copy(target_host));

    auto fail = [&](const std::string& code, const std::string& message, bool transient) -> ProxySocket {
        close_sock(fd);
        error.code = code;
        error.message = message;
        error.transient = transient;
        return kInvalidProxySocket;
    };

    if (proxy.type == ProxyType::Socks4 || proxy.type == ProxyType::Socks4a) {
        uint8_t ip_bytes[4] = {0, 0, 0, 1};
        std::string remote_name;
        in_addr v4{};
        if (inet_pton(AF_INET, clean_target.c_str(), &v4) == 1) {
            std::memcpy(ip_bytes, &v4.s_addr, 4);
        } else if (proxy.type == ProxyType::Socks4a) {
            if (clean_target.empty() || clean_target.size() > 255) {
                return fail("target_unreachable", "目标主机名无效", false);
            }
            remote_name = clean_target;
        } else {
            struct addrinfo hints{};
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            struct addrinfo* res = nullptr;
            if (::getaddrinfo(clean_target.c_str(), nullptr, &hints, &res) != 0 || !res) {
                return fail("target_unreachable", "SOCKS4 代理无法将目标解析为 IPv4：" + clean_target, false);
            }
            auto* sin = reinterpret_cast<struct sockaddr_in*>(res->ai_addr);
            std::memcpy(ip_bytes, &sin->sin_addr.s_addr, 4);
            ::freeaddrinfo(res);
        }
        std::vector<uint8_t> req;
        req.push_back(0x04);
        req.push_back(0x01);
        req.push_back(static_cast<uint8_t>((target_port >> 8) & 0xff));
        req.push_back(static_cast<uint8_t>(target_port & 0xff));
        req.insert(req.end(), ip_bytes, ip_bytes + 4);
        req.insert(req.end(), proxy.username.begin(), proxy.username.end());
        req.push_back(0x00);
        if (!remote_name.empty()) {
            req.insert(req.end(), remote_name.begin(), remote_name.end());
            req.push_back(0x00);
        }
        if (!send_all(fd, req.data(), req.size(), deadline, cancelled)) {
            return fail("proxy_timeout", "代理 SOCKS4 请求发送超时", true);
        }
        uint8_t reply[8] = {0};
        if (!recv_exact(fd, reply, sizeof(reply), deadline, cancelled)) {
            return fail("proxy_timeout", "等待代理 SOCKS4 响应超时", false);
        }
        if (reply[0] != 0x00 && reply[0] != 0x04) {
            return fail("proxy_error", "代理 SOCKS4 响应格式无效", true);
        }
        if (reply[1] != 0x5a) {
            std::string reason;
            switch (reply[1]) {
                case 0x5b: reason = "请求被拒绝或无法连接"; break;
                case 0x5c: reason = "代理需要 identd 认证"; break;
                case 0x5d: reason = "代理用户 ID 不匹配"; break;
                default: reason = "代理返回错误码 " + std::to_string(reply[1]); break;
            }
            const bool refused = reply[1] == 0x5b;
            return fail(refused ? "target_unreachable" : "proxy_auth_failed",
                        "经代理连接 " + clean_target + ":" + std::to_string(target_port) + " 失败：" + reason,
                        false);
        }
    } else if (proxy.type == ProxyType::Socks5) {
        std::vector<uint8_t> greeting;
        greeting.push_back(0x05);
        if (!proxy.username.empty()) {
            greeting.push_back(0x02);
            greeting.push_back(0x00);
            greeting.push_back(0x02);
        } else {
            greeting.push_back(0x01);
            greeting.push_back(0x00);
        }
        if (!send_all(fd, greeting.data(), greeting.size(), deadline, cancelled)) {
            return fail("proxy_timeout", "代理握手失败（发送方法协商超时）", true);
        }
        uint8_t reply[2] = {0, 0};
        if (!recv_exact(fd, reply, sizeof(reply), deadline, cancelled) || reply[0] != 0x05) {
            return fail("proxy_timeout", "代理握手失败（未收到有效响应）", true);
        }
        if (reply[1] == 0xff) {
            return fail("proxy_auth_failed", "代理拒绝认证方式", true);
        }
        if (reply[1] == 0x02) {
            if (proxy.username.empty()) return fail("proxy_auth_failed", "代理要求用户名密码认证", true);
            std::vector<uint8_t> auth;
            auth.push_back(0x01);
            const auto add_field = [&](const std::string& s) {
                const size_t n = std::min<size_t>(s.size(), 255);
                auth.push_back(static_cast<uint8_t>(n));
                auth.insert(auth.end(), s.begin(), s.begin() + static_cast<long>(n));
            };
            add_field(proxy.username);
            add_field(proxy.password);
            if (!send_all(fd, auth.data(), auth.size(), deadline, cancelled) ||
                !recv_exact(fd, reply, 2, deadline, cancelled) || reply[1] != 0x00) {
                return fail("proxy_auth_failed", "代理用户名密码认证失败", true);
            }
        } else if (reply[1] != 0x00) {
            return fail("proxy_error", "代理返回了不支持的认证方式", true);
        }

        std::vector<uint8_t> req;
        req.push_back(0x05);
        req.push_back(0x01);
        req.push_back(0x00);
        in_addr a4{};
        in6_addr a6{};
        const bool is_v4 = inet_pton(AF_INET, clean_target.c_str(), &a4) == 1;
        const bool is_v6 = !is_v4 && inet_pton(AF_INET6, clean_target.c_str(), &a6) == 1;
        if (is_v4) {
            req.push_back(0x01);
            const auto* bytes = reinterpret_cast<const uint8_t*>(&a4.s_addr);
            req.insert(req.end(), bytes, bytes + 4);
        } else if (is_v6) {
            req.push_back(0x04);
            const auto* bytes = reinterpret_cast<const uint8_t*>(&a6.s6_addr);
            req.insert(req.end(), bytes, bytes + 16);
        } else {
            if (clean_target.empty() || clean_target.size() > 255) {
                return fail("target_unreachable", "目标主机名无效", false);
            }
            req.push_back(0x03);
            req.push_back(static_cast<uint8_t>(clean_target.size()));
            req.insert(req.end(), clean_target.begin(), clean_target.end());
        }
        req.push_back(static_cast<uint8_t>((target_port >> 8) & 0xff));
        req.push_back(static_cast<uint8_t>(target_port & 0xff));
        if (!send_all(fd, req.data(), req.size(), deadline, cancelled)) {
            return fail("proxy_timeout", "代理请求发送超时", true);
        }
        uint8_t head[4] = {0, 0, 0, 0};
        if (!recv_exact(fd, head, sizeof(head), deadline, cancelled)) {
            return fail("proxy_timeout", "等待代理响应超时", false);
        }
        if (head[0] != 0x05) return fail("proxy_error", "代理响应格式无效", true);
        if (head[1] != 0x00) {
            std::string reason;
            switch (head[1]) {
                case 0x01: reason = "代理一般性失败"; break;
                case 0x02: reason = "代理策略不允许连接"; break;
                case 0x03: reason = "目标网络不可达"; break;
                case 0x04: reason = "目标主机不可达"; break;
                case 0x05: reason = "目标拒绝连接"; break;
                case 0x06: reason = "TTL 超时"; break;
                case 0x07: reason = "代理不支持 CONNECT 命令"; break;
                case 0x08: reason = "代理不支持目标地址类型"; break;
                default: reason = "代理返回错误码 " + std::to_string(head[1]); break;
            }
            const bool refused = head[1] == 0x05;
            return fail(refused ? "target_refused" : "target_unreachable",
                        "经代理连接 " + clean_target + ":" + std::to_string(target_port) + " 失败：" + reason,
                        false);
        }
        size_t skip = 0;
        if (head[3] == 0x01) skip = 4 + 2;
        else if (head[3] == 0x04) skip = 16 + 2;
        else if (head[3] == 0x03) {
            uint8_t alen = 0;
            if (!recv_exact(fd, &alen, 1, deadline, cancelled)) {
                return fail("proxy_timeout", "代理响应不完整", false);
            }
            skip = static_cast<size_t>(alen) + 2;
        } else {
            return fail("proxy_error", "代理返回了未知地址类型", true);
        }
        std::vector<uint8_t> discard(skip);
        if (skip > 0 && !recv_exact(fd, discard.data(), discard.size(), deadline, cancelled)) {
            return fail("proxy_timeout", "代理响应不完整", false);
        }
    } else if (proxy.type == ProxyType::HttpConnect) {
        std::string authority = clean_target.find(':') != std::string::npos ? "[" + clean_target + "]" : clean_target;
        authority += ":" + std::to_string(target_port);
        std::string request = "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority +
                              "\r\nProxy-Connection: Keep-Alive\r\n";
        if (!proxy.username.empty()) {
            const std::string creds = proxy.username + ":" + proxy.password;
            static const char* b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            std::string encoded;
            for (size_t i = 0; i < creds.size(); i += 3) {
                const uint32_t v = (static_cast<uint32_t>(static_cast<uint8_t>(creds[i])) << 16) |
                                   (i + 1 < creds.size() ? static_cast<uint32_t>(static_cast<uint8_t>(creds[i + 1])) << 8 : 0) |
                                   (i + 2 < creds.size() ? static_cast<uint32_t>(static_cast<uint8_t>(creds[i + 2])) : 0);
                encoded.push_back(b64chars[(v >> 18) & 0x3f]);
                encoded.push_back(b64chars[(v >> 12) & 0x3f]);
                encoded.push_back(i + 1 < creds.size() ? b64chars[(v >> 6) & 0x3f] : '=');
                encoded.push_back(i + 2 < creds.size() ? b64chars[v & 0x3f] : '=');
            }
            request += "Proxy-Authorization: Basic " + encoded + "\r\n";
        }
        request += "\r\n";
        if (!send_all(fd, request.data(), request.size(), deadline, cancelled)) {
            return fail("proxy_timeout", "代理 CONNECT 发送超时", true);
        }
        std::string response;
        char buf[1024];
        while (response.find("\r\n\r\n") == std::string::npos && response.size() < 64 * 1024) {
            const int n = recv_some(fd, buf, sizeof(buf), deadline, cancelled);
            if (n <= 0) return fail("proxy_timeout", "等待代理 CONNECT 响应超时", false);
            response.append(buf, static_cast<size_t>(n));
        }
        if (response.find("\r\n\r\n") == std::string::npos) {
            return fail("proxy_error", "代理 CONNECT 响应过大", true);
        }
        const size_t line_end = response.find("\r\n");
        const std::string status_line = line_end == std::string::npos ? response : response.substr(0, line_end);
        int status = 0;
        const size_t sp = status_line.find(' ');
        if (sp != std::string::npos) {
            try {
                status = std::stoi(status_line.substr(sp + 1));
            } catch (...) {
                status = 0;
            }
        }
        if (status < 200 || status >= 300) {
            if (status == 407) return fail("proxy_auth_failed", "HTTP 代理要求认证（407）", true);
            return fail("proxy_error", "HTTP 代理 CONNECT 失败（状态码 " + std::to_string(status) + "）", false);
        }
    } else {
        return fail("proxy_unavailable", "不支持的代理协议", true);
    }
    set_nonblocking(fd, false);
#ifndef _WIN32
    set_sock_opts(fd);
#endif
    return static_cast<ProxySocket>(fd);
}

void close_proxy_socket(ProxySocket socket) {
    if (socket == kInvalidProxySocket) return;
    close_raw(static_cast<Sock>(socket));
}

std::vector<std::pair<std::string, std::string>> proxy_child_env(const ProxyEndpoint& proxy) {
    std::vector<std::pair<std::string, std::string>> env;
    if (!proxy.valid()) return env;
    const std::string host = proxy.host.find(':') != std::string::npos ? "[" + proxy.host + "]" : proxy.host;
    const std::string authority = host + ":" + std::to_string(proxy.port);
    std::string scheme = "http://";
    if (proxy.type == ProxyType::Socks5) scheme = "socks5://";
    else if (proxy.type == ProxyType::Socks4) scheme = "socks4://";
    else if (proxy.type == ProxyType::Socks4a) scheme = "socks4a://";
    const std::string url = scheme + authority;
    env.emplace_back("HTTP_PROXY", url);
    env.emplace_back("HTTPS_PROXY", url);
    env.emplace_back("ALL_PROXY", url);
    env.emplace_back("http_proxy", url);
    env.emplace_back("https_proxy", url);
    env.emplace_back("all_proxy", url);
    std::string no_proxy;
    if (const char* existing = std::getenv("NO_PROXY"); existing && *existing) no_proxy = existing;
    auto append = [&](const std::string& item) {
        if (!no_proxy.empty()) no_proxy += ",";
        no_proxy += item;
    };
    for (const char* item : {"127.0.0.1", "localhost", "::1"}) {
        if (no_proxy.find(item) == std::string::npos) append(item);
    }
    env.emplace_back("NO_PROXY", no_proxy);
    env.emplace_back("no_proxy", no_proxy);
    return env;
}

} // namespace keybox
