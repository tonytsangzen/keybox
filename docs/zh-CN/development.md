[English](../development.md) | **简体中文**

# 开发与构建

## 依赖

- C++17 编译器（macOS 使用 Xcode Command Line Tools）、CMake ≥ 3.20、Ninja（可选）
- OpenSSL ≥ 3（`libcrypto`）、SQLite 3、pthreads
- libssh2 ≥ 1.11（内建 SSH 客户端的 SSH / SFTP / SCP 协议栈；CMake 优先通过 `pkg-config` 查找，找不到时回退到 `find_path` / `find_library`，也可手动指定 `-DLIBSSH2_INCLUDE_DIR=... -DLIBSSH2_LIBRARY=...`）
- Node.js ≥ 20 与 npm（构建前端）
- macOS 额外无需安装 WebView 依赖（系统自带 WebKit）；`ssh-keygen` 与 `sshd` 仅测试需要

macOS 示例：

```bash
brew install cmake ninja openssl sqlite libssh2 node
```

## 一键构建

```bash
./scripts/build.sh
```

脚本会依次执行 `npm ci && npm run build`（在 `web/` 下）、CMake 配置与编译、运行 C++ 测试。构建完成后得到单个可执行文件 `build/keybox`，前端资源已内嵌其中。

也可以分步执行：

```bash
cd web && npm ci && npm run build && cd ..
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

## 运行

```bash
./build/keybox                 # 打开原生桌面窗口（默认 1280×840，可调整）
./build/keybox --no-gui        # 仅启动本地服务，在浏览器中打开输出的 URL
./build/keybox --help
```

| 参数 | 说明 |
| --- | --- |
| `--port <N>` | 界面 / API 监听端口，默认 `0`（自动分配空闲端口）；仅绑定 `127.0.0.1` |
| `--mcp-port <N>` | MCP 独立固定监听端口，默认 `17321`；可用环境变量 `KEYBOX_MCP_PORT` 覆盖（命令行优先）；传 `0` 为自动分配空闲端口；仅绑定 `127.0.0.1`。端口被占用时启动失败并提示，不会静默改用随机端口 |
| `--no-gui` | 不打开 WebView 窗口，仅提供本地服务；`Ctrl+C` 或 `SIGTERM` 退出 |
| `--data-dir <PATH>` | 数据目录，默认位置见 [安全模型 · 数据位置](security.md#数据位置) |
| `--ssh-dir <PATH>` | 导入/导出使用的 SSH 目录，默认 `~/.ssh` |
| `--kube-dir <PATH>` | kubeconfig 扫描与导出使用的 .kube 目录，默认 `~/.kube` |
| `--web-dir <PATH>` | 从磁盘目录加载前端资源（开发调试用）；默认使用二进制内嵌资源 |
| `--kdf-iterations <N>` | 主密码 KDF 强度参数（历史 PBKDF2 迭代次数；默认 `600000`；低于 `10000` 会降低新版 scrypt 强度，仅建议自动化测试使用） |
| `--probe-interval <N>` | 后台定时探测主机存活的间隔秒数，默认 `300`（5 分钟）；`0` 完全关闭定时探测（解锁后立即执行首轮探测；可在设置页随时关闭/开启后台扫描） |

首次启动会输出 `KEYBOX_URL=http://127.0.0.1:<port>/?token=<token>` 与 `KEYBOX_MCP_URL=http://127.0.0.1:<mcp-port>/mcp` 日志；无界面模式下用前者打开浏览器，Agent 使用后者作为固定 MCP 端点（重启后保持不变）。界面访问令牌仅在本次进程生命周期内有效；MCP 端点默认固定为 `http://127.0.0.1:17321/mcp`，可通过 `--mcp-port` / `KEYBOX_MCP_PORT` 调整。

### 环境变量

| 变量 | 说明 |
| --- | --- |
| `KEYBOX_MCP_PORT` | 覆盖 MCP 固定监听端口（默认 `17321`，命令行 `--mcp-port` 优先） |
| `KEYBOX_SYSTEM_PROXY` | 设为 `0` 时强制关闭系统代理检测 |
| `KEYBOX_PROXY_URL` | 覆盖系统代理地址（测试或手动指定） |
| `KEYBOX_KUBECTL` | 指定 kubectl 可执行文件路径（默认取 PATH 中的 `kubectl`） |
| `KEYBOX_NO_GUI` | 设为非空值时等同于 `--no-gui` |
| `KEYBOX_TERMINAL` / `KEYBOX_TERMINAL_APP` | 指定系统终端启动命令（Linux 回退到 `TERMINAL`） |
| `KEYBOX_SIGN_DIR` | `scripts/package_macos.sh` 的签名材料目录（含 `rcodesign`、`cert.pem`、`key.pem`） |
| `KEYBOX_BIN` | `tests/e2e_api.mjs` 使用的二进制路径（默认 `build/keybox`） |

> `KEYBOX_TAKEOVER_*` 与 `KEYBOX_ASKPASS_*` 由「系统 ssh 接管」生成的包装脚本 / 助手内部使用，普通使用无需手动设置。

## macOS 打包与安装

```bash
./scripts/package_macos.sh       # 生成 build/Keybox.app（含 Info.plist、1024 图标生成的 .icns 与 ad-hoc 签名）
ditto build/Keybox.app /Applications/Keybox.app
open /Applications/Keybox.app
```

`.app` 包只封装当前 `build/keybox` 可执行文件、应用图标与 `Info.plist`（Bundle ID `com.keybox.app`，最低 macOS 11），不包含源码或数据；应用数据仍保存在 `~/Library/Application Support/Keybox`。

### 桌面窗口与后台驻留（macOS）

- 窗口与 Dock 显示 Keybox 应用图标；系统菜单栏显示钥匙状态图标，点击后下拉菜单提供「打开主窗口」与「退出 Keybox」。
- 点击窗口关闭按钮或按 `Cmd+W` 会关闭并销毁主界面 WebView 窗口，**不会退出进程**：应用切换为 `NSApplicationActivationPolicyAccessory` 状态栏模式并隐藏 Dock 图标，只保留菜单栏状态栏入口；MCP 授权通道、本地 API 与端口映射继续在后台运行，待处理 MCP 请求通过状态栏图标提示；点击菜单栏「打开主窗口」会恢复 `Regular` 模式（Dock 图标重新出现）并重新创建显示主界面窗口。
- 菜单栏「退出 Keybox」、`Cmd+Q`、`SIGINT` / `SIGTERM` 会请求完整退出：停止 HTTP / MCP 监听、清理窗口与状态栏项并退出进程；`--no-gui` 模式不创建窗口与状态栏图标。

### 前端开发模式

```bash
# 终端 A：启动后端（无界面模式）
./build/keybox --no-gui --port 8787
# 终端 B：Vite 开发服务器，把 /api 代理到后端
cd web && VITE_API_TARGET=http://127.0.0.1:8787 npm run dev
```

用后端日志中的完整 URL（带 `?token=`）打开 `http://localhost:5173/`。

## 其他平台

- **Linux**：安装 `libwebkit2gtk-4.1-dev libgtk-3-dev libssl-dev libsqlite3-dev libssh2-1-dev pkg-config` 后执行 `./scripts/build.sh`。
- **Windows**：使用 MSVC 与 CMake；WebView2 SDK 会在配置阶段通过 NuGet 自动获取（也可用 `-DWEBVIEW2_SDK_DIR=...` 指定本地 SDK）；需要自行提供 libssh2（如 vcpkg 安装 `libssh2` 并让其 pkg-config / 头文件与库可被 CMake 找到）。需要 WebView2 Runtime。
- 本仓库在 macOS（arm64）上完成完整构建、单元测试、API 端到端测试与界面流程验证；Windows / Linux 路径已编写但未在本机实测。

## 相关文档

- 测试与覆盖范围：[testing.md](testing.md)
- 模块划分与目录说明：[architecture.md](architecture.md)
