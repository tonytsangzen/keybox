#include "netprobe.h"

#include <chrono>
#include <cstring>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace km {

namespace {

std::string display_host(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') return host.substr(1, host.size() - 2);
    return host;
}

#ifdef _WIN32
using SocketT = SOCKET;
#else
using SocketT = int;
#endif

void read_banner(SocketT fd, ProbeResult& result) {
    char buf[256];
    ssize_t n = ::recv(fd, buf, sizeof(buf) - 1, 0);
    if (n > 0) {
        buf[n] = '\0';
        std::string banner(buf, static_cast<size_t>(n));
        size_t nl = banner.find_first_of("\r\n");
        if (nl != std::string::npos) banner.resize(nl);
        result.banner = banner;
    }
}

} // namespace

ProbeResult tcp_ssh_probe(const std::string& host, int port, int timeout_ms) {
    ProbeResult result;
    std::string target = display_host(host);
    std::string port_str = std::to_string(port);

#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        result.error = "无法初始化网络";
        return result;
    }
#endif

    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    int gai = getaddrinfo(target.c_str(), port_str.c_str(), &hints, &res);
    if (gai != 0 || !res) {
        result.error = "无法解析主机名: " + target;
#ifdef _WIN32
        WSACleanup();
#endif
        return result;
    }

    auto start = std::chrono::steady_clock::now();
    int last_errno = 0;

    for (struct addrinfo* ai = res; ai && !result.ok; ai = ai->ai_next) {
#ifdef _WIN32
        SOCKET fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd == INVALID_SOCKET) {
            last_errno = WSAGetLastError();
            continue;
        }
        u_long nonblock = 1;
        ioctlsocket(fd, FIONBIO, &nonblock);
        int rc = ::connect(fd, ai->ai_addr, static_cast<int>(ai->ai_addrlen));
        if (rc == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(fd, &wfds);
            struct timeval tv {};
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            if (::select(0, nullptr, &wfds, nullptr, &tv) > 0) {
                int so_error = 0;
                int len = sizeof(so_error);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_error), &len);
                if (so_error == 0) {
                    rc = 0;
                } else {
                    rc = SOCKET_ERROR;
                    last_errno = so_error;
                }
            } else {
                rc = SOCKET_ERROR;
                last_errno = WSAETIMEDOUT;
            }
        } else if (rc == SOCKET_ERROR) {
            last_errno = WSAGetLastError();
        }
        if (rc != 0) {
            ::closesocket(fd);
            continue;
        }
        nonblock = 0;
        ioctlsocket(fd, FIONBIO, &nonblock);
        DWORD tv_ms = 2000;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv_ms), sizeof(tv_ms));
        result.latency_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
        read_banner(fd, result);
        ::closesocket(fd);
        result.ok = true;
#else
        int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }
        int flags = ::fcntl(fd, F_GETFL, 0);
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int rc = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS) {
            struct pollfd pfd {};
            pfd.fd = fd;
            pfd.events = POLLOUT;
            int pr = ::poll(&pfd, 1, timeout_ms);
            if (pr > 0) {
                int so_error = 0;
                socklen_t len = sizeof(so_error);
                ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &len);
                if (so_error == 0) {
                    rc = 0;
                } else {
                    last_errno = so_error;
                }
            } else {
                last_errno = (pr == 0) ? ETIMEDOUT : errno;
            }
        } else if (rc != 0) {
            last_errno = errno;
        }
        if (rc != 0) {
            ::close(fd);
            continue;
        }
        ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        struct timeval tv {};
        tv.tv_sec = 2;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        result.latency_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
        read_banner(fd, result);
        ::close(fd);
        result.ok = true;
#endif
    }

    freeaddrinfo(res);
#ifdef _WIN32
    WSACleanup();
#endif
    if (!result.ok) {
        if (last_errno == ETIMEDOUT
#ifdef _WIN32
            || last_errno == WSAETIMEDOUT
#endif
        ) {
            result.error = "连接超时（" + std::to_string(timeout_ms) + " ms）";
        } else {
            result.error = "无法连接到 " + target + ":" + port_str;
        }
    }
    return result;
}

} // namespace km
