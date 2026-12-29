#include "pod_terminal.h"

#include "crypto.h"
#include "error.h"
#include "fsutil.h"
#include "kube_ops.h"
#include "proc.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <filesystem>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#ifdef __APPLE__
#include <util.h>
#else
#include <pty.h>
#endif
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace keybox::podterm {
namespace {

constexpr size_t kOutputQueueSoftLimit = 2u * 1024 * 1024;

int64_t now_s() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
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

struct OutputEvent {
    bool is_exit = false;
    uint64_t seq = 0;
    std::string data;
    int exit_code = -1;
    std::string error;
};

struct PodSession {
    std::string id;
    int64_t cluster_id = 0;
    std::string cluster_name;
    std::string pod_namespace;
    std::string pod;
    std::string container;
    int64_t created_at = 0;

    std::atomic<bool> stop{false};
    std::mutex mu;
    std::condition_variable cv;
    std::deque<OutputEvent> events;
    size_t queued_bytes = 0;
    uint64_t next_seq = 1;
    std::map<uint64_t, uint64_t> sub_cursors;

    std::string input;
    int cols = 100;
    int rows = 30;
    int pending_cols = 100;
    int pending_rows = 30;
    bool resize_dirty = false;

    bool closed = false;
    bool thread_done = false;
    std::string status = "connected";
    int exit_code = -1;
    std::string error;

#ifndef _WIN32
    int master_fd = -1;
    pid_t pid = -1;
#endif
    std::string temp_path;
    std::thread thread;
    std::mutex join_mu;
};

struct PodSub {
    uint64_t id = 0;
    std::shared_ptr<PodSession> session;
};

void prune_locked(PodSession& s) {
    while (!s.events.empty() && !s.events.front().is_exit) {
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

void push_output(PodSession& s, std::string data) {
    if (data.empty()) return;
    std::lock_guard<std::mutex> lk(s.mu);
    OutputEvent ev;
    ev.is_exit = false;
    ev.seq = s.next_seq++;
    ev.data = std::move(data);
    s.queued_bytes += ev.data.size();
    s.events.push_back(std::move(ev));
    prune_locked(s);
    s.cv.notify_all();
}

#ifndef _WIN32
void pod_session_thread(std::shared_ptr<PodSession> s) {
    std::string pending_input;
    bool stop_req = false;
    bool master_eof = false;
    bool transport_error = false;
    bool reaped = false;
    int child_status = 0;
    std::string err;
    std::vector<char> buf(32 * 1024);
    int master = s->master_fd;
    pid_t pid = s->pid;

    auto close_master = [&]() {
        if (master >= 0) {
            ::close(master);
            master = -1;
            s->master_fd = -1;
        }
    };
    auto try_reap = [&]() -> bool {
        if (reaped) return true;
        int st = 0;
        pid_t w = ::waitpid(pid, &st, WNOHANG);
        if (w == pid) {
            reaped = true;
            child_status = st;
            return true;
        }
        return false;
    };
    auto terminate_child = [&]() {
        if (reaped) return;
        ::kill(-pid, SIGHUP);
        ::kill(pid, SIGTERM);
        for (int i = 0; i < 30 && !reaped; ++i) {
            if (try_reap()) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        if (!reaped) {
            ::kill(-pid, SIGKILL);
            ::kill(pid, SIGKILL);
            int st = 0;
            while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {
            }
            reaped = true;
            child_status = st;
        }
    };

    while (!s->stop.load()) {
        bool apply_resize = false;
        int want_cols = s->cols;
        int want_rows = s->rows;
        {
            std::lock_guard<std::mutex> lk(s->mu);
            if (!s->input.empty()) {
                pending_input.append(s->input);
                s->input.clear();
            }
            if (s->resize_dirty) {
                s->resize_dirty = false;
                apply_resize = true;
                want_cols = s->pending_cols;
                want_rows = s->pending_rows;
            }
        }
        if (apply_resize && master >= 0) {
            struct winsize ws {};
            ws.ws_col = static_cast<unsigned short>(want_cols);
            ws.ws_row = static_cast<unsigned short>(want_rows);
            ::ioctl(master, TIOCSWINSZ, &ws);
        }

        if (master >= 0 && !master_eof) {
            struct pollfd pfd {};
            pfd.fd = master;
            pfd.events = POLLIN;
            if (!pending_input.empty()) pfd.events |= POLLOUT;
            int pr = ::poll(&pfd, 1, 20);
            if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
                for (int i = 0; i < 8; ++i) {
                    ssize_t n = ::read(master, buf.data(), buf.size());
                    if (n > 0) {
                        push_output(*s, std::string(buf.data(), static_cast<size_t>(n)));
                        continue;
                    }
                    if (n == 0) {
                        master_eof = true;
                        break;
                    }
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EIO) {
                        master_eof = true;
                        break;
                    }
                    transport_error = true;
                    err = std::string("读取 Pod 终端输出失败：") + std::strerror(errno);
                    break;
                }
            }
            if (!pending_input.empty() && (pfd.revents & POLLOUT) && !transport_error) {
                ssize_t n = ::write(master, pending_input.data(), pending_input.size());
                if (n > 0) {
                    pending_input.erase(0, static_cast<size_t>(n));
                } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    pending_input.clear();
                }
            }
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }

        if (try_reap()) break;
        if (transport_error) break;
    }

    stop_req = s->stop.load();
    if (!reaped) {
        if (stop_req) terminate_child();
        else {
            // kubectl may still be flushing exit output; give it a short grace period.
            for (int i = 0; i < 20 && !reaped; ++i) {
                if (try_reap()) break;
                if (master >= 0) {
                    ssize_t n = ::read(master, buf.data(), buf.size());
                    if (n > 0) push_output(*s, std::string(buf.data(), static_cast<size_t>(n)));
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            if (!reaped) terminate_child();
        }
    }
    // Drain any remaining buffered PTY output after the child exits.
    if (master >= 0) {
        for (int i = 0; i < 32; ++i) {
            ssize_t n = ::read(master, buf.data(), buf.size());
            if (n > 0) {
                push_output(*s, std::string(buf.data(), static_cast<size_t>(n)));
            } else {
                break;
            }
        }
    }
    close_master();

    int exit_code = -1;
    if (reaped) {
        if (WIFEXITED(child_status)) exit_code = WEXITSTATUS(child_status);
        else if (WIFSIGNALED(child_status)) exit_code = 128 + WTERMSIG(child_status);
    }
    if (!s->temp_path.empty()) {
        fsutil::remove_regular_file(s->temp_path);
    }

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
        ev.is_exit = true;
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
#endif

} // namespace

struct PodTerminalManager::Impl {
    Service& service;
    sshclient::SshClientManager& ssh;
    std::mutex mu;
    std::map<std::string, std::shared_ptr<PodSession>> sessions;
    std::mutex subs_mu;
    std::map<uint64_t, std::shared_ptr<PodSub>> subs;
    std::atomic<uint64_t> next_sub_id{1};
    std::mutex shutdown_mu;
    bool shutdown_done = false;

    Impl(Service& svc, sshclient::SshClientManager& ssh_mgr) : service(svc), ssh(ssh_mgr) {}

    static json session_json(const PodSession& s) {
        json j;
        j["id"] = s.id;
        j["cluster_id"] = s.cluster_id;
        j["cluster_name"] = s.cluster_name;
        j["namespace"] = s.pod_namespace;
        j["pod"] = s.pod;
        j["container"] = s.container;
        j["status"] = s.status;
        j["exit_code"] = s.exit_code;
        j["error"] = s.error;
        j["created_at"] = s.created_at;
        j["cols"] = s.cols;
        j["rows"] = s.rows;
        return j;
    }

    std::shared_ptr<PodSession> require_session(const std::string& id) {
        std::lock_guard<std::mutex> lk(mu);
        auto it = sessions.find(id);
        if (it == sessions.end()) throw Error("session_not_found", "Pod 终端会话不存在", 404);
        return it->second;
    }

    void close_one(const std::shared_ptr<PodSession>& s) {
        if (!s) return;
        s->stop.store(true);
        {
            std::lock_guard<std::mutex> lk(s->mu);
            s->cv.notify_all();
        }
        {
            std::lock_guard<std::mutex> lk(s->join_mu);
            if (s->thread.joinable()) s->thread.join();
        }
        if (!s->temp_path.empty()) fsutil::remove_regular_file(s->temp_path);
        std::lock_guard<std::mutex> lk(mu);
        sessions.erase(s->id);
    }
};

PodTerminalManager::PodTerminalManager(Service& service, sshclient::SshClientManager& ssh)
    : impl_(std::make_unique<Impl>(service, ssh)) {}

PodTerminalManager::~PodTerminalManager() {
    if (impl_) shutdown();
}

json PodTerminalManager::create_session(int64_t kube_config_id, const json& params) {
#ifdef _WIN32
    (void)kube_config_id;
    (void)params;
    throw Error("not_supported", "当前平台暂不支持内建 Pod 终端", 501);
#else
    Impl& impl = *impl_;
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
        if (!container.empty() && !valid_k8s_name(container, 63, true)) throw Error("invalid_input", "container 名称无效", 400);
    }
    int cols = params.value("cols", 100);
    int rows = params.value("rows", 30);
    cols = std::clamp(cols, 20, 500);
    rows = std::clamp(rows, 5, 200);

    const json meta = impl.service.get_kube_config(kube_config_id);
    const std::string cluster_name = meta.value("name", "");
    std::string content = impl.service.kube_config_content_for_internal_use(kube_config_id);
    struct ZeroGuard {
        std::string& s;
        ~ZeroGuard() { crypto::secure_zero(s); }
    } zero{content};

    const std::string temp_dir = (fs::path(impl.service.data_dir()) / "tmp" / "connect").string();
    std::string dir_err;
    if (!fsutil::ensure_private_dir(temp_dir, dir_err)) {
        throw Error("io_error", "无法准备 Pod 终端临时目录: " + dir_err, 500);
    }
    cleanup_stale_connect_files(temp_dir);
    const std::string temp_path = fsutil::join_path(temp_dir, "kube-" + crypto::random_hex(8) + ".yaml");
    if (fsutil::write_secure_file(temp_path, content, 0600, false) != fsutil::WriteStatus::Ok) {
        throw Error("io_error", "无法写入临时 kubeconfig 文件", 500);
    }
    struct TempCleanup {
        std::string path;
        bool armed = true;
        ~TempCleanup() {
            if (armed) fsutil::remove_regular_file(path);
        }
    } temp_cleanup{temp_path, true};

    kubeops::RunOutcome outcome;
    std::vector<std::string> argv = kubeops::build_session_args(
        impl.service, impl.ssh, kube_config_id, meta, content, temp_path,
        kubeops::build_pod_exec_args(ns, pod, container), outcome);

    struct winsize ws {};
    ws.ws_col = static_cast<unsigned short>(cols);
    ws.ws_row = static_cast<unsigned short>(rows);
    int master = -1;
    pid_t pid = ::forkpty(&master, nullptr, nullptr, &ws);
    if (pid < 0) {
        throw Error("io_error", "无法创建伪终端：" + std::string(std::strerror(errno)), 500);
    }
    if (pid == 0) {
        long maxfd = ::sysconf(_SC_OPEN_MAX);
        if (maxfd < 0 || maxfd > 4096) maxfd = 1024;
        for (int fd = 3; fd < maxfd; ++fd) ::close(fd);
        for (const auto& kv : proxy_child_env(outcome.proxy)) {
            ::setenv(kv.first.c_str(), kv.second.c_str(), 1);
        }
        const std::string exe = proc::kubectl_executable();
        std::vector<char*> cargv;
        cargv.push_back(const_cast<char*>(exe.c_str()));
        for (auto& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
        cargv.push_back(nullptr);
        if (exe.find('/') != std::string::npos) ::execv(exe.c_str(), cargv.data());
        else ::execvp(exe.c_str(), cargv.data());
        const char msg[] = "无法启动 kubectl：未找到可执行文件或没有执行权限（可通过环境变量 KEYBOX_KUBECTL 指定路径）\r\n";
        ssize_t ig = ::write(STDERR_FILENO, msg, sizeof(msg) - 1);
        (void)ig;
        ::_exit(127);
    }
    int flags = ::fcntl(master, F_GETFL, 0);
    if (flags >= 0) ::fcntl(master, F_SETFL, flags | O_NONBLOCK);

    auto s = std::make_shared<PodSession>();
    s->id = "p" + crypto::random_hex(8);
    s->cluster_id = kube_config_id;
    s->cluster_name = cluster_name;
    s->pod_namespace = ns;
    s->pod = pod;
    s->container = container;
    s->created_at = now_s();
    s->cols = cols;
    s->rows = rows;
    s->pending_cols = cols;
    s->pending_rows = rows;
    s->master_fd = master;
    s->pid = pid;
    s->temp_path = temp_path;
    temp_cleanup.armed = false; // ownership moves to the session thread
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        impl.sessions[s->id] = s;
    }
    try {
        s->thread = std::thread(pod_session_thread, s);
    } catch (const std::exception& e) {
        {
            std::lock_guard<std::mutex> lk(impl.mu);
            impl.sessions.erase(s->id);
        }
        ::kill(-pid, SIGKILL);
        ::kill(pid, SIGKILL);
        int st = 0;
        ::waitpid(pid, &st, 0);
        ::close(master);
        s->master_fd = -1;
        fsutil::remove_regular_file(temp_path);
        throw Error("internal", std::string("无法启动 Pod 终端线程：") + e.what(), 500);
    }
    std::string detail = "在内建终端中连接 Pod " + ns + "/" + pod;
    if (!container.empty()) detail += "（容器：" + container + "）";
    if (outcome.used_tunnel) detail += "，经跳板机隧道";
    try {
        impl.service.record_audit("kube_config.pod_connect", "kube_config", kube_config_id, cluster_name, detail);
    } catch (...) {
    }
    std::lock_guard<std::mutex> lk(s->mu);
    return Impl::session_json(*s);
#endif
}

json PodTerminalManager::list_sessions() {
    Impl& impl = *impl_;
    std::vector<std::shared_ptr<PodSession>> list;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        for (auto& kv : impl.sessions) list.push_back(kv.second);
    }
    json arr = json::array();
    for (auto& s : list) {
        std::lock_guard<std::mutex> lk(s->mu);
        arr.push_back(Impl::session_json(*s));
    }
    return {{"sessions", arr}};
}

json PodTerminalManager::get_session(const std::string& id) {
    Impl& impl = *impl_;
    auto s = impl.require_session(id);
    std::lock_guard<std::mutex> lk(s->mu);
    return Impl::session_json(*s);
}

void PodTerminalManager::close_session(const std::string& id) {
    Impl& impl = *impl_;
    std::shared_ptr<PodSession> s;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        auto it = impl.sessions.find(id);
        if (it == impl.sessions.end()) return;
        s = it->second;
    }
    impl.close_one(s);
}

void PodTerminalManager::close_sessions_for_cluster(int64_t kube_config_id) {
    Impl& impl = *impl_;
    std::vector<std::shared_ptr<PodSession>> list;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        for (auto& kv : impl.sessions) {
            if (kv.second->cluster_id == kube_config_id) list.push_back(kv.second);
        }
    }
    for (auto& s : list) impl.close_one(s);
}

void PodTerminalManager::close_all_sessions() {
    Impl& impl = *impl_;
    std::vector<std::shared_ptr<PodSession>> list;
    {
        std::lock_guard<std::mutex> lk(impl.mu);
        for (auto& kv : impl.sessions) list.push_back(kv.second);
    }
    for (auto& s : list) impl.close_one(s);
}

uint64_t PodTerminalManager::open_stream(const std::string& id) {
    Impl& impl = *impl_;
    auto s = impl.require_session(id);
    auto sub = std::make_shared<PodSub>();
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

bool PodTerminalManager::step_stream(uint64_t sub_id, sshclient::StreamSink& sink) {
    Impl& impl = *impl_;
    std::shared_ptr<PodSub> sub;
    {
        std::lock_guard<std::mutex> lk(impl.subs_mu);
        auto it = impl.subs.find(sub_id);
        if (it == impl.subs.end()) return false;
        sub = it->second;
    }
    PodSession& s = *sub->session;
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
            if (!ev.is_exit) {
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

void PodTerminalManager::close_stream(uint64_t sub_id) {
    Impl& impl = *impl_;
    std::shared_ptr<PodSub> sub;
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

void PodTerminalManager::input(const std::string& id, const std::string& data) {
    Impl& impl = *impl_;
    auto s = impl.require_session(id);
    if (data.empty()) return;
    std::lock_guard<std::mutex> lk(s->mu);
    if (s->closed) throw Error("session_closed", "Pod 终端会话已结束", 409);
    if (s->input.size() + data.size() > 16u * 1024 * 1024) throw Error("invalid_input", "输入数据过大", 400);
    s->input.append(data);
}

void PodTerminalManager::resize(const std::string& id, int cols, int rows) {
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

void PodTerminalManager::shutdown() {
    Impl& impl = *impl_;
    {
        std::lock_guard<std::mutex> lk(impl.shutdown_mu);
        if (impl.shutdown_done) return;
        impl.shutdown_done = true;
    }
    close_all_sessions();
    std::lock_guard<std::mutex> lk(impl.subs_mu);
    impl.subs.clear();
}

} // namespace keybox::podterm
