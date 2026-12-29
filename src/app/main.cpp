#include "core/crypto.h"
#include "core/error.h"
#include "core/service.h"
#include "core/ssh_takeover.h"
#include "gui.h"
#include "server/api.h"

#include <atomic>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>

#ifndef _WIN32
#include <pthread.h>
#include <signal.h>
#endif

namespace {

keybox::ApiServer* g_server = nullptr;

#ifdef _WIN32
void handle_signal(int) {
    if (g_server) g_server->stop();
    keybox::terminate_gui();
}
#endif

bool parse_port_value(const std::string& raw, int& out) {
    if (raw.empty() || raw.size() > 5) return false;
    for (char c : raw) {
        if (c < '0' || c > '9') return false;
    }
    try {
        int v = std::stoi(raw);
        if (v < 0 || v > 65535) return false;
        out = v;
        return true;
    } catch (...) {
        return false;
    }
}

void print_usage() {
    std::cout << "Keybox — SSH 密钥管理工具\n\n"
                 "用法: keybox [选项]\n\n"
                 "选项:\n"
                 "  --port <N>            界面 / API 监听端口（默认 0，自动分配空闲端口）\n"
                 "  --mcp-port <N>        MCP 固定监听端口（默认 17321，可用环境变量 KEYBOX_MCP_PORT 覆盖；\n"
                 "                        0 为自动分配空闲端口）\n"
                 "  --no-gui              不打开桌面窗口，仅启动本地服务（CTRL+C 退出）\n"
                 "  --data-dir <PATH>     数据目录（默认: 系统应用数据目录）\n"
                 "  --ssh-dir <PATH>      导入/导出使用的 SSH 目录（默认: ~/.ssh）\n"
                 "  --kube-dir <PATH>     kubeconfig 导入/导出使用的 .kube 目录（默认: ~/.kube）\n"
                 "  --web-dir <PATH>      从磁盘加载前端资源（开发模式；默认使用内嵌资源）\n"
                 "  --kdf-iterations <N>  主密码 KDF 强度参数（历史 PBKDF2 迭代次数；默认 600000；\n"
                 "                        低于 10000 会降低新版 scrypt 强度，仅建议自动化测试使用）\n"
                 "  --probe-interval <N>  定时探测主机存活的间隔秒数（默认 300，0 关闭）\n"
                 "  --version             显示版本\n"
                 "  --help                显示此帮助\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 2) {
        const std::string mode = argv[1];
        if (mode == "--ssh-shim") return keybox::sshtakeover::run_shim_mode(argc, argv);
        if (mode == "--ssh-askpass") return keybox::sshtakeover::run_askpass_mode(argc, argv);
    }
    int port = 0;
    int mcp_port = keybox::kDefaultMcpPort;
    if (const char* env_mcp = std::getenv("KEYBOX_MCP_PORT")) {
        const std::string raw = env_mcp;
        if (!raw.empty() && !parse_port_value(raw, mcp_port)) {
            std::cerr << "环境变量 KEYBOX_MCP_PORT 无效（需为 0 到 65535 的整数）\n";
            return 2;
        }
    }
    bool no_gui = false;
    std::string data_dir;
    std::string ssh_dir;
    std::string kube_dir;
    std::string web_dir;
    uint32_t kdf_iterations = 600000;
    uint32_t probe_interval_seconds = 300;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto next_value = [&](const char* name) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "选项 " << name << " 缺少参数\n";
                std::exit(2);
            }
            return argv[++i];
        };
        if (arg == "--help" || arg == "-h") {
            print_usage();
            return 0;
        } else if (arg == "--version") {
            std::cout << "keybox 1.0.0\n";
            return 0;
        } else if (arg == "--no-gui" || arg == "--headless") {
            no_gui = true;
        } else if (arg == "--port") {
            const std::string raw = next_value("--port");
            if (!parse_port_value(raw, port)) {
                std::cerr << "端口参数无效（需为 0 到 65535 的整数）\n";
                return 2;
            }
        } else if (arg == "--mcp-port") {
            const std::string raw = next_value("--mcp-port");
            if (!parse_port_value(raw, mcp_port)) {
                std::cerr << "MCP 端口参数无效（需为 0 到 65535 的整数）\n";
                return 2;
            }
        } else if (arg == "--data-dir") {
            data_dir = next_value("--data-dir");
        } else if (arg == "--ssh-dir") {
            ssh_dir = next_value("--ssh-dir");
        } else if (arg == "--kube-dir") {
            kube_dir = next_value("--kube-dir");
        } else if (arg == "--web-dir") {
            web_dir = next_value("--web-dir");
        } else if (arg == "--kdf-iterations") {
            try {
                long long v = std::stoll(next_value("--kdf-iterations"));
                if (v < 1 || v > 10000000) throw std::out_of_range("kdf");
                kdf_iterations = static_cast<uint32_t>(v);
            } catch (...) {
                std::cerr << "kdf 迭代次数无效\n";
                return 2;
            }
        } else if (arg == "--probe-interval") {
            try {
                long long v = std::stoll(next_value("--probe-interval"));
                if (v < 0 || v > 86400) throw std::out_of_range("probe");
                probe_interval_seconds = static_cast<uint32_t>(v);
            } catch (...) {
                std::cerr << "主机探测间隔无效（需为 0 到 86400 的整数秒）\n";
                return 2;
            }
        } else {
            std::cerr << "未知选项: " << arg << "\n";
            print_usage();
            return 2;
        }
    }

#ifndef _WIN32
    // Route SIGINT/SIGTERM to a dedicated sigwait() thread so both the HTTP
    // server and the native WebView window can shut down cleanly.
    sigset_t sigset;
    sigemptyset(&sigset);
    sigaddset(&sigset, SIGINT);
    sigaddset(&sigset, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &sigset, nullptr);
#endif

    try {
        keybox::ServiceOptions options;
        options.data_dir = data_dir;
        options.ssh_dir = ssh_dir;
        options.kube_dir = kube_dir;
        options.kdf_iterations = kdf_iterations;
        options.host_probe_interval_ms = probe_interval_seconds * 1000u;

        keybox::Service service(options);
        service.start_sweeper();

        const std::string token = keybox::crypto::random_hex(24);
        keybox::ApiServer server(service, token, web_dir);
        const int bound_port = server.bind("127.0.0.1", port, mcp_port);
        const int bound_mcp_port = server.mcp_port();
        const std::string url = "http://127.0.0.1:" + std::to_string(bound_port) + "/?token=" + token;
        const std::string mcp_url = "http://127.0.0.1:" + std::to_string(bound_mcp_port) + "/mcp";
        g_server = &server;

#ifdef _WIN32
        std::signal(SIGINT, handle_signal);
        std::signal(SIGTERM, handle_signal);
        auto shutdown_signals = [] {};
#else
        std::thread signal_thread([sigset]() mutable {
            int sig = 0;
            if (sigwait(&sigset, &sig) == 0) {
                if (g_server) g_server->stop();
                keybox::terminate_gui();
            }
        });
        auto shutdown_signals = [&signal_thread]() {
            pthread_kill(signal_thread.native_handle(), SIGTERM);
            if (signal_thread.joinable()) signal_thread.join();
        };
#endif

        std::cout << "KEYBOX_URL=" << url << "\n"
                  << "KEYBOX_MCP_URL=" << mcp_url << "\n"
                  << "Keybox 已启动\n"
                  << "  界面地址: http://127.0.0.1:" << bound_port << "/\n"
                  << "  MCP 端点: " << mcp_url << "\n"
                  << "  数据目录: " << service.data_dir() << "\n"
                  << "  SSH 目录: " << service.ssh_dir() << std::endl;

#ifdef KEYBOX_HAS_GUI
        const char* env_no_gui = std::getenv("KEYBOX_NO_GUI");
        const bool use_gui = !no_gui && !(env_no_gui && std::string(env_no_gui) == "1");
        if (use_gui) {
            std::thread server_thread([&] { server.listen_after_bind(); });
            int rc = keybox::run_gui(url, "Keybox · SSH 密钥管理", 1280, 840);
            server.stop();
            if (server_thread.joinable()) server_thread.join();
            service.stop_sweeper();
            shutdown_signals();
            return rc;
        }
        int rc = server.listen_after_bind();
        service.stop_sweeper();
        shutdown_signals();
        return rc;
#else
        if (!no_gui) {
            std::cerr << "本次构建未包含 WebView 支持，已回退到无界面模式。请使用浏览器打开上面的地址。\n";
        }
        int rc = server.listen_after_bind();
        service.stop_sweeper();
        shutdown_signals();
        return rc;
#endif
    } catch (const keybox::Error& e) {
        std::cerr << "启动失败: " << e.what() << "\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "启动失败: " << e.what() << "\n";
        return 1;
    }
}
