#include "proc.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdlib>

#ifndef _WIN32
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace keybox::proc {
namespace {

#ifndef _WIN32
void close_fd(int& fd) {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

void set_nonblocking_fd(int fd) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}
#endif

} // namespace

Result run(const std::string& executable, const std::vector<std::string>& args, int timeout_ms, size_t max_output,
           const std::vector<std::pair<std::string, std::string>>& env) {
    Result res;
#ifndef _WIN32
    auto started = std::chrono::steady_clock::now();
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (::pipe(out_pipe) != 0) {
        res.err = "无法创建进程管道";
        return res;
    }
    if (::pipe(err_pipe) != 0) {
        close_fd(out_pipe[0]);
        close_fd(out_pipe[1]);
        res.err = "无法创建进程管道";
        return res;
    }
    pid_t pid = ::fork();
    if (pid < 0) {
        close_fd(out_pipe[0]);
        close_fd(out_pipe[1]);
        close_fd(err_pipe[0]);
        close_fd(err_pipe[1]);
        res.err = "无法启动进程";
        return res;
    }
    if (pid == 0) {
        ::close(out_pipe[0]);
        ::close(err_pipe[0]);
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::close(out_pipe[1]);
        ::close(err_pipe[1]);
        std::vector<char*> argv;
        argv.push_back(const_cast<char*>(executable.c_str()));
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        for (const auto& kv : env) {
            ::setenv(kv.first.c_str(), kv.second.c_str(), 1);
        }
        if (executable.find('/') != std::string::npos) {
            ::execv(executable.c_str(), argv.data());
        } else {
            ::execvp(executable.c_str(), argv.data());
        }
        const char msg[] = "无法启动 kubectl：未找到可执行文件或没有执行权限（可通过环境变量 KEYBOX_KUBECTL 指定路径）\n";
        ssize_t ignored = ::write(STDERR_FILENO, msg, sizeof(msg) - 1);
        (void)ignored;
        ::_exit(127);
    }
    close_fd(out_pipe[1]);
    close_fd(err_pipe[1]);
    set_nonblocking_fd(out_pipe[0]);
    set_nonblocking_fd(err_pipe[0]);

    auto deadline = started + std::chrono::milliseconds(timeout_ms);
    std::vector<char> buf(32 * 1024);
    bool out_open = true;
    bool err_open = true;
    auto drain = [&](int fd, std::string& target, bool& open) {
        for (int i = 0; i < 8; ++i) {
            ssize_t n = ::read(fd, buf.data(), buf.size());
            if (n > 0) {
                if (target.size() < max_output) {
                    size_t room = max_output - target.size();
                    target.append(buf.data(), std::min(static_cast<size_t>(n), room));
                    if (static_cast<size_t>(n) > room) res.truncated = true;
                } else {
                    res.truncated = true;
                }
                continue;
            }
            if (n == 0) {
                open = false;
                break;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            open = false;
            break;
        }
    };

    while (out_open || err_open) {
        if (std::chrono::steady_clock::now() >= deadline) {
            res.timed_out = true;
            ::kill(pid, SIGKILL);
            break;
        }
        struct pollfd pfds[2]{};
        int out_idx = -1;
        int err_idx = -1;
        int nfds = 0;
        if (out_open) {
            out_idx = nfds;
            pfds[nfds].fd = out_pipe[0];
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        if (err_open) {
            err_idx = nfds;
            pfds[nfds].fd = err_pipe[0];
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        int pr = ::poll(pfds, static_cast<nfds_t>(nfds), 20);
        if (pr > 0) {
            if (out_idx >= 0 && (pfds[out_idx].revents & (POLLIN | POLLHUP | POLLERR))) drain(out_pipe[0], res.out, out_open);
            if (err_idx >= 0 && (pfds[err_idx].revents & (POLLIN | POLLHUP | POLLERR))) drain(err_pipe[0], res.err, err_open);
        } else if (pr < 0 && errno != EINTR) {
            break;
        }
    }
    if (res.timed_out) {
        if (out_open) drain(out_pipe[0], res.out, out_open);
        if (err_open) drain(err_pipe[0], res.err, err_open);
    }
    close_fd(out_pipe[0]);
    close_fd(err_pipe[0]);
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (WIFEXITED(status)) res.exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) res.exit_code = 128 + WTERMSIG(status);
    else res.exit_code = -1;
    res.duration_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
#else
    (void)executable;
    (void)args;
    (void)timeout_ms;
    (void)max_output;
    res.err = "当前平台不支持本地进程执行";
#endif
    return res;
}

std::string kubectl_executable() {
    const char* env_exe = std::getenv("KEYBOX_KUBECTL");
    return (env_exe && *env_exe) ? std::string(env_exe) : std::string("kubectl");
}

} // namespace keybox::proc
