[English](Development-and-Testing) | **简体中文**

# 开发与测试

完整细节见 `docs/zh-CN/development.md`、`docs/zh-CN/architecture.md`、`docs/zh-CN/testing.md`、`CONTRIBUTING.zh-CN.md`。专页见 [架构与目录结构](Architecture-zh-CN)、[测试](Testing-zh-CN)、[HTTP API 摘要](API-zh-CN)。

## 架构

- 单个 C++17 可执行文件：WebView 窗口 → 本地界面 / API HTTP 服务（内嵌 React 资源，`/api/*` 校验 `X-Keybox-Token` 与 Host）→ Service 业务层（保险库、密钥生命周期、主机、导入导出、审计）+ McpManager。
- 独立 MCP 监听器使用固定端口（默认 `17321`），只暴露 `/mcp` 与 `/mcp/auth/*`。
- SQLite（WAL，`0600`）、`~/.ssh` 导出文件、审计日志。
- `src/core`：核心逻辑，不依赖 HTTP / UI；`src/server`：HTTP 路由与静态资源；`src/app`：启动、WebView 壳层与 macOS 状态栏；`web/`：React 19 + TypeScript + Vite；`tests/`：`test_core.cpp`、`e2e_api.mjs`；`third_party/`：nlohmann/json、cpp-httplib、webview。

## 构建与运行

```bash
./scripts/build.sh
./build/keybox            # 桌面窗口
./build/keybox --no-gui   # 仅本地服务（浏览器访问）
```

常用环境变量：`KEYBOX_MCP_PORT`、`KEYBOX_SYSTEM_PROXY=0`、`KEYBOX_PROXY_URL`、`KEYBOX_KUBECTL`、`KEYBOX_NO_GUI`、`KEYBOX_TERMINAL` / `KEYBOX_TERMINAL_APP`、`KEYBOX_SIGN_DIR`。

前端开发：

```bash
./build/keybox --no-gui --port 8787
cd web && VITE_API_TARGET=http://127.0.0.1:8787 npm run dev
```

macOS 应用包：

```bash
./scripts/package_macos.sh
ditto build/Keybox.app /Applications/Keybox.app
```

GitHub Actions CI 在 macOS 上构建并测试，在 Linux 与 Windows 上执行构建检查（`.github/workflows/ci.yml`）。

## 测试

```bash
./scripts/test.sh
```

- C++ 核心测试：4286 项检查；覆盖加密、密钥格式与 `ssh-keygen` 互操作、主机 / 配置解析、探测、跳板链、内建 SSH / SFTP / SCP / 端口映射、公钥部署、`.kube` 保险库、MCP 授权、Kubernetes / Pods、MCP sudo、指纹自动授权、SQLite 加密、系统 ssh 接管。
- HTTP API 端到端测试：1730 项检查；启动真实进程与真实 `sshd`，覆盖保险库、密钥、主机、代理、内建 SSH、MCP 固定端口与授权、Kubernetes / Pods、风险提示、UI 锁定、大模型配置、请求审计、系统 ssh 接管。
- 界面流程在开发期间使用无头 Chrome 验证，完整清单见 `docs/zh-CN/testing.md`。

## 贡献

- 先阅读 `CONTRIBUTING.zh-CN.md` 与 `CODE_OF_CONDUCT.zh-CN.md`。
- 保持分层：核心逻辑放在 `src/core` 并补充单元测试；行为变化时同步更新中英文文档（`docs/`、`docs/zh-CN/`）与 Wiki 页面。
- 不要提交任何真实密钥、密码、令牌、本地数据库或日志。
- 安全问题请按 `SECURITY.zh-CN.md` 私下报告。
