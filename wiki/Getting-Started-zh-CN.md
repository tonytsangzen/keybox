[English](Getting-Started) | **简体中文**

# 快速开始

## 依赖

- C++17 编译器（macOS 使用 Xcode Command Line Tools）、CMake ≥ 3.20、Ninja（可选）
- OpenSSL ≥ 3、SQLite 3、pthreads、libssh2 ≥ 1.11
- Node.js ≥ 20 与 npm（构建前端）
- macOS 无需额外 WebView 依赖；`ssh-keygen` 与 `sshd` 仅测试需要

```bash
# macOS 示例
brew install cmake ninja openssl sqlite libssh2 node
```

Linux：`libwebkit2gtk-4.1-dev libgtk-3-dev libssl-dev libsqlite3-dev libssh2-1-dev pkg-config`。
Windows：MSVC + CMake，WebView2 SDK 通过 NuGet 自动获取，需自行提供 libssh2（如 vcpkg）。

## 构建

```bash
./scripts/build.sh
```

脚本会构建 React 前端（`web/`）、嵌入二进制、编译后端并运行 C++ 测试，产物为 `build/keybox`。

分步构建：

```bash
cd web && npm ci && npm run build && cd ..
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

## 运行

```bash
./build/keybox                 # 打开原生桌面窗口（默认 1280×840）
./build/keybox --no-gui        # 仅启动本地服务，在浏览器打开输出的 URL
./build/keybox --help
./build/keybox --version
```

| 参数 | 说明 |
| --- | --- |
| `--port <N>` | 界面 / API 端口（默认 `0` 自动分配；仅绑定 `127.0.0.1`） |
| `--mcp-port <N>` | MCP 固定端口（默认 `17321`；`0` 自动分配；环境变量 `KEYBOX_MCP_PORT`） |
| `--no-gui` | 无界面服务模式 |
| `--data-dir <PATH>` | 数据目录 |
| `--ssh-dir <PATH>` | SSH 目录（默认 `~/.ssh`） |
| `--kube-dir <PATH>` | `.kube` 目录（默认 `~/.kube`） |
| `--web-dir <PATH>` | 从磁盘加载前端资源（开发用） |
| `--kdf-iterations <N>` | 历史 PBKDF2 迭代次数（仅测试；默认 `600000`） |
| `--probe-interval <N>` | 主机探测间隔秒数（默认 `300`，`0` 关闭） |

启动日志输出 `KEYBOX_URL=http://127.0.0.1:<port>/?token=<token>` 与 `KEYBOX_MCP_URL=http://127.0.0.1:17321/mcp`。

环境变量：`KEYBOX_MCP_PORT`、`KEYBOX_SYSTEM_PROXY=0`、`KEYBOX_PROXY_URL`、`KEYBOX_KUBECTL`、`KEYBOX_NO_GUI`、`KEYBOX_TERMINAL` / `KEYBOX_TERMINAL_APP`、`KEYBOX_SIGN_DIR`、`KEYBOX_BIN`。

## macOS 应用包

```bash
./scripts/package_macos.sh
ditto build/Keybox.app /Applications/Keybox.app
open /Applications/Keybox.app
```

Bundle ID `com.keybox.app`，最低 macOS 11。应用数据仍位于 `~/Library/Application Support/Keybox`。

## 首次使用

1. 创建主密码（至少 12 个字符，遗失无法恢复）。
2. 从 `~/.ssh` 导入密钥 / 主机，或手动添加；通过内建 SSH 终端连接。
3. 可选：在 Kubernetes 页面从 `.kube` 导入 kubeconfig。
4. 可选：在「设置 → 大模型配置」配置模型，用于安全预审核与终端 AI 助手。
5. 通过 MCP 端点 `http://127.0.0.1:17321/mcp` 接入 Agent，在全局授权弹窗中按明确命令列表逐项授权。

## 前端开发模式

```bash
./build/keybox --no-gui --port 8787
cd web && VITE_API_TARGET=http://127.0.0.1:8787 npm run dev
```

用后端日志中带 `?token=` 的完整 URL 打开 `http://localhost:5173/`。修改 `web/src` 后需先 `npm run build` 再重新编译后端以刷新内嵌资源。

## 下一步

- [安全模型](Security-zh-CN) · [SSH 与终端](SSH-and-Terminal-zh-CN) · [MCP](MCP-zh-CN) · [功能概览](Features-zh-CN)
