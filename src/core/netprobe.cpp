#include "netprobe.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <ifaddrs.h>
#include <map>
#include <mutex>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace keybox {

namespace {

constexpr char kPingPayload[] = "keybox-ping-v1";
constexpr size_t kPingPayloadLen = sizeof(kPingPayload) - 1;

std::string display_host(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') return host.substr(1, host.size() - 2);
    return host;
}

#ifndef _WIN32

uint16_t checksum16(const uint8_t* data, size_t len) {
    uint32_t sum = 0;
    while (len > 1) {
        sum += static_cast<uint32_t>((static_cast<uint16_t>(data[0]) << 8) | data[1]);
        data += 2;
        len -= 2;
    }
    if (len == 1) sum += static_cast<uint32_t>(data[0]) << 8;
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return static_cast<uint16_t>(~sum & 0xffffu);
}

uint16_t checksum16_icmpv6(const in6_addr& src, const in6_addr& dst, const std::vector<uint8_t>& packet) {
    std::vector<uint8_t> pseudo;
    pseudo.reserve(40 + packet.size());
    pseudo.insert(pseudo.end(), src.s6_addr, src.s6_addr + 16);
    pseudo.insert(pseudo.end(), dst.s6_addr, dst.s6_addr + 16);
    const uint32_t len = static_cast<uint32_t>(packet.size());
    pseudo.push_back(static_cast<uint8_t>((len >> 24) & 0xff));
    pseudo.push_back(static_cast<uint8_t>((len >> 16) & 0xff));
    pseudo.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
    pseudo.push_back(static_cast<uint8_t>(len & 0xff));
    pseudo.push_back(0);
    pseudo.push_back(0);
    pseudo.push_back(0);
    pseudo.push_back(58); // IPPROTO_ICMPV6
    pseudo.insert(pseudo.end(), packet.begin(), packet.end());
    return checksum16(pseudo.data(), pseudo.size());
}

bool icmp_reply_matches(const uint8_t* data, size_t len, int family, uint16_t expect_id, bool check_id, uint16_t expect_seq) {
    if (family == AF_INET) {
        if (len >= 1 && (data[0] >> 4) == 4) {
            const size_t ihl = static_cast<size_t>(data[0] & 0x0f) * 4;
            if (ihl < 20 || len <= ihl) return false;
            data += ihl;
            len -= ihl;
        }
        if (len < 8 || data[0] != 0 || data[1] != 0) return false;
    } else {
        if (len < 8 || data[0] != 129 || data[1] != 0) return false;
    }
    const uint16_t seq = static_cast<uint16_t>((static_cast<uint16_t>(data[6]) << 8) | data[7]);
    if (seq != expect_seq) return false;
    if (check_id) {
        const uint16_t id = static_cast<uint16_t>((static_cast<uint16_t>(data[4]) << 8) | data[5]);
        if (id != expect_id) return false;
    }
    return len >= 8 + kPingPayloadLen && std::memcmp(data + 8, kPingPayload, kPingPayloadLen) == 0;
}

#endif

} // namespace

ProbeResult ping_probe(const std::string& host, int timeout_ms) {
    ProbeResult result;
    std::string target = display_host(host);
    if (timeout_ms < 1) timeout_ms = 1;

#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        result.error = "无法初始化网络";
        return result;
    }
    struct addrinfo hints {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    int gai = getaddrinfo(target.c_str(), nullptr, &hints, &res);
    if (gai != 0 || !res) {
        result.error = "无法解析主机名: " + target;
        WSACleanup();
        return result;
    }
    HANDLE icmp = IcmpCreateFile();
    if (icmp == INVALID_HANDLE_VALUE) {
        freeaddrinfo(res);
        WSACleanup();
        result.error = "无法创建 Ping 探测套接字";
        return result;
    }
    alignas(ICMP_ECHO_REPLY) uint8_t reply[sizeof(ICMP_ECHO_REPLY) + kPingPayloadLen + 64] = {};
    const auto start = std::chrono::steady_clock::now();
    for (struct addrinfo* ai = res; ai && !result.ok; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET || !ai->ai_addr) continue;
        const auto* sin = reinterpret_cast<const sockaddr_in*>(ai->ai_addr);
        DWORD rc = IcmpSendEcho(icmp, sin->sin_addr.s_addr, const_cast<char*>(kPingPayload),
                                static_cast<WORD>(kPingPayloadLen), nullptr, reply, sizeof(reply), static_cast<DWORD>(timeout_ms));
        if (rc > 0) {
            auto* echo = reinterpret_cast<ICMP_ECHO_REPLY*>(reply);
            if (echo->Status == IP_SUCCESS) {
                result.ok = true;
                result.latency_ms = static_cast<int>(echo->RoundTripTime);
                break;
            }
        }
    }
    IcmpCloseHandle(icmp);
    freeaddrinfo(res);
    if (!result.ok) result.error = "Ping 超时（" + std::to_string(timeout_ms) + " ms）";
    WSACleanup();
    return result;
#else
    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = 0;
    struct addrinfo* res = nullptr;
    int gai = getaddrinfo(target.c_str(), nullptr, &hints, &res);
    if (gai != 0 || !res) {
        result.error = "无法解析主机名: " + target;
        return result;
    }

    struct PingSocket {
        int fd = -1;
        bool raw = false;
        int family = AF_UNSPEC;
        uint16_t id = 0;
    };
    static std::atomic<uint16_t> next_id{1};
    const uint16_t seq = 1;
    constexpr size_t kMaxResolvedAddresses = 8;
    std::vector<PingSocket> active;
    bool sent_any = false;
    int resolve_count = 0;
    const auto start = std::chrono::steady_clock::now();

    for (struct addrinfo* ai = res; ai && resolve_count < static_cast<int>(kMaxResolvedAddresses); ai = ai->ai_next) {
        if (!ai->ai_addr || (ai->ai_family != AF_INET && ai->ai_family != AF_INET6)) continue;
        ++resolve_count;
        const int proto = ai->ai_family == AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6;
        int fd = ::socket(ai->ai_family, SOCK_DGRAM, proto);
        bool raw = false;
        if (fd < 0) {
            fd = ::socket(ai->ai_family, SOCK_RAW, proto);
            raw = true;
        }
        if (fd < 0) continue;
        ::fcntl(fd, F_SETFD, FD_CLOEXEC);
        if (::connect(fd, ai->ai_addr, ai->ai_addrlen) != 0) {
            ::close(fd);
            continue;
        }
        uint16_t id = next_id.fetch_add(1);
        if (id == 0) id = next_id.fetch_add(1);
        std::vector<uint8_t> packet(8 + kPingPayloadLen, 0);
        packet[0] = ai->ai_family == AF_INET ? 8 : 128; // echo request
        packet[4] = static_cast<uint8_t>((id >> 8) & 0xff);
        packet[5] = static_cast<uint8_t>(id & 0xff);
        packet[6] = static_cast<uint8_t>((seq >> 8) & 0xff);
        packet[7] = static_cast<uint8_t>(seq & 0xff);
        std::memcpy(packet.data() + 8, kPingPayload, kPingPayloadLen);
        uint16_t csum = 0;
        if (ai->ai_family == AF_INET) {
            csum = checksum16(packet.data(), packet.size());
        } else {
            sockaddr_in6 local{};
            socklen_t local_len = sizeof(local);
            if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &local_len) != 0) {
                ::close(fd);
                continue;
            }
            const auto* dst = reinterpret_cast<const sockaddr_in6*>(ai->ai_addr);
            csum = checksum16_icmpv6(local.sin6_addr, dst->sin6_addr, packet);
        }
        packet[2] = static_cast<uint8_t>((csum >> 8) & 0xff);
        packet[3] = static_cast<uint8_t>(csum & 0xff);
        const ssize_t sent = ::send(fd, packet.data(), packet.size(), 0);
        if (sent != static_cast<ssize_t>(packet.size())) {
            ::close(fd);
            continue;
        }
        active.push_back(PingSocket{fd, raw, ai->ai_family, id});
        sent_any = true;
    }
    freeaddrinfo(res);

    if (!active.empty()) {
        const auto deadline = start + std::chrono::milliseconds(timeout_ms);
        while (!active.empty()) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            const auto remain = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            std::vector<pollfd> pfds;
            pfds.reserve(active.size());
            for (const auto& item : active) {
                pollfd pfd{};
                pfd.fd = item.fd;
                pfd.events = POLLIN;
                pfds.push_back(pfd);
            }
            const int pr = ::poll(pfds.data(), pfds.size(), static_cast<int>(std::max<int64_t>(1, remain)));
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) break;
            for (size_t i = 0; i < active.size();) {
                const short revents = pfds[i].revents;
                if (revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) {
                    if (revents & POLLIN) {
                        uint8_t buf[1024];
                        const ssize_t n = ::recv(active[i].fd, buf, sizeof(buf), 0);
                        if (n > 0 && icmp_reply_matches(buf, static_cast<size_t>(n), active[i].family, active[i].id,
                                                        active[i].raw, seq)) {
                            result.ok = true;
                            result.latency_ms = static_cast<int>(
                                std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - start)
                                    .count());
                            if (result.latency_ms < 0) result.latency_ms = 0;
                            break;
                        }
                    }
                    if (revents & (POLLERR | POLLHUP | POLLNVAL)) {
                        ::close(active[i].fd);
                        active.erase(active.begin() + static_cast<long>(i));
                        pfds.erase(pfds.begin() + static_cast<long>(i));
                        continue;
                    }
                }
                ++i;
            }
            if (result.ok) break;
        }
    }
    for (auto& item : active) {
        if (item.fd >= 0) ::close(item.fd);
    }
    if (!result.ok) {
        result.error = sent_any ? ("Ping 超时（" + std::to_string(timeout_ms) + " ms）")
                                : ("无法 Ping 通 " + target + "（无法创建或发送探测包）");
    }
    return result;
#endif
}

ProbeResult proxy_tcp_probe(const ProxyEndpoint& proxy, const std::string& host, int port, int timeout_ms) {
    ProbeResult result;
    result.via_proxy = true;
    const auto start = std::chrono::steady_clock::now();
    ProxyError err;
    const ProxySocket sock = proxy_connect_target(proxy, host, port, timeout_ms, err);
    if (sock == kInvalidProxySocket) {
        result.error = err.message.empty() ? "经代理连接失败" : err.message;
        result.error_code = err.code;
        result.proxy_transient = err.transient;
        return result;
    }
    close_proxy_socket(sock);
    result.ok = true;
    result.latency_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
    if (result.latency_ms < 0) result.latency_ms = 0;
    return result;
}

namespace {

std::string strip_brackets(std::string host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
    return host;
}

bool parse_ipv4(const std::string& text, uint32_t& out_host_order) {
    in_addr addr{};
    if (inet_pton(AF_INET, text.c_str(), &addr) != 1) return false;
    out_host_order = ntohl(addr.s_addr);
    return true;
}

std::vector<uint32_t> resolve_ipv4_cached(const std::string& host) {
    uint32_t literal = 0;
    if (parse_ipv4(host, literal)) return {literal};
#ifdef _WIN32
    return {};
#else
    static std::mutex cache_mu;
    static std::map<std::string, std::pair<std::chrono::steady_clock::time_point, std::vector<uint32_t>>> cache;
    {
        std::lock_guard<std::mutex> lk(cache_mu);
        auto it = cache.find(host);
        if (it != cache.end() && it->second.first > std::chrono::steady_clock::now()) return it->second.second;
    }
    std::vector<uint32_t> out;
    struct addrinfo hints {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) == 0 && res) {
        for (struct addrinfo* ai = res; ai; ai = ai->ai_next) {
            if (!ai->ai_addr || ai->ai_family != AF_INET) continue;
            const auto* sin = reinterpret_cast<const sockaddr_in*>(ai->ai_addr);
            const uint32_t ip = ntohl(sin->sin_addr.s_addr);
            if (std::find(out.begin(), out.end(), ip) == out.end()) out.push_back(ip);
        }
        freeaddrinfo(res);
    }
    {
        std::lock_guard<std::mutex> lk(cache_mu);
        if (cache.size() > 256) cache.clear();
        cache[host] = {std::chrono::steady_clock::now() + std::chrono::seconds(30), out};
    }
    return out;
#endif
}

} // namespace

std::vector<LocalNetwork> local_ipv4_networks() {
    static std::mutex cache_mu;
    static std::vector<LocalNetwork> cached;
    static std::chrono::steady_clock::time_point expires{};
    {
        std::lock_guard<std::mutex> lk(cache_mu);
        if (expires > std::chrono::steady_clock::now()) return cached;
    }
    std::vector<LocalNetwork> found;
#ifdef _WIN32
    // Windows support is intentionally conservative: callers fall back to non-bypass behavior.
#else
    struct ifaddrs* ifs = nullptr;
    if (getifaddrs(&ifs) == 0 && ifs) {
        for (struct ifaddrs* it = ifs; it; it = it->ifa_next) {
            if (!it->ifa_addr || !it->ifa_netmask || it->ifa_addr->sa_family != AF_INET) continue;
            if ((it->ifa_flags & IFF_UP) == 0) continue;
            const auto* sin = reinterpret_cast<const sockaddr_in*>(it->ifa_addr);
            const auto* mask_sin = reinterpret_cast<const sockaddr_in*>(it->ifa_netmask);
            const uint32_t addr = ntohl(sin->sin_addr.s_addr);
            const uint32_t mask = ntohl(mask_sin->sin_addr.s_addr);
            if (mask == 0) continue;
            const uint32_t network = addr & mask;
            char addr_buf[INET_ADDRSTRLEN] = {0};
            char mask_buf[INET_ADDRSTRLEN] = {0};
            char net_buf[INET_ADDRSTRLEN] = {0};
            in_addr a{};
            a.s_addr = htonl(addr);
            inet_ntop(AF_INET, &a, addr_buf, sizeof(addr_buf));
            a.s_addr = htonl(mask);
            inet_ntop(AF_INET, &a, mask_buf, sizeof(mask_buf));
            a.s_addr = htonl(network);
            inet_ntop(AF_INET, &a, net_buf, sizeof(net_buf));
            const int prefix = __builtin_popcount(mask);
            bool duplicate = false;
            for (const auto& existing : found) {
                if (existing.address == addr_buf && existing.netmask == mask_buf) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) continue;
            LocalNetwork entry;
            entry.interface_name = it->ifa_name ? it->ifa_name : "";
            entry.address = addr_buf;
            entry.netmask = mask_buf;
            entry.cidr = std::string(net_buf) + "/" + std::to_string(prefix);
            found.push_back(std::move(entry));
        }
        freeifaddrs(ifs);
    }
#endif
    std::lock_guard<std::mutex> lk(cache_mu);
    cached = found;
    expires = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    return cached;
}

bool ip_in_local_networks(const std::string& address, const std::vector<LocalNetwork>& networks) {
    uint32_t ip = 0;
    if (!parse_ipv4(strip_brackets(address), ip)) return false;
    for (const auto& net : networks) {
        uint32_t addr = 0;
        uint32_t mask = 0;
        if (!parse_ipv4(net.address, addr) || !parse_ipv4(net.netmask, mask) || mask == 0) continue;
        if ((ip & mask) == (addr & mask)) return true;
    }
    return false;
}

bool host_in_local_networks(const std::string& host, const std::vector<LocalNetwork>& networks) {
    std::string target = strip_brackets(host);
    if (target.empty()) return false;
    const auto ips = resolve_ipv4_cached(target);
    for (uint32_t ip : ips) {
        for (const auto& net : networks) {
            uint32_t addr = 0;
            uint32_t mask = 0;
            if (!parse_ipv4(net.address, addr) || !parse_ipv4(net.netmask, mask) || mask == 0) continue;
            if ((ip & mask) == (addr & mask)) return true;
        }
    }
    return false;
}

} // namespace keybox
