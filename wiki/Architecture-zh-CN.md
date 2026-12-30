[English](Architecture) | **简体中文**

# 架构与目录结构

Keybox 以单个 C++17 可执行文件交付，内嵌 React 界面，并运行两个回环 HTTP 监听器：随机端口的令牌保护界面/API 服务，以及固定端口的独立 MCP 端点。完整说明见 `docs/zh-CN/architecture.md`。

```mermaid
flowchart TB
  subgraph App["Keybox 可执行文件（单 C++17 进程）"]
    UI["原生 WebView<br/>React 19 + TypeScript 界面"]
    API["本地界面 / API 服务<br/>127.0.0.1 随机端口<br/>校验 X-Keybox-Token 与 Host"]
    MCP["独立 MCP 监听器<br/>127.0.0.1:17321<br/>/mcp 与 /mcp/auth/*"]
    SVC["Service 业务层<br/>保险库、密钥、主机、密码箱、kubeconfig、审计"]
    MGR["McpManager<br/>白名单、审批、令牌"]
    CORE["核心模块<br/>crypto、sshkey、ssh_client、proxy、kube_ops、pod_terminal"]
    DB[("SQLite WAL, 0600<br/>AES-256-GCM 字段级加密")]
    EXP["~/.ssh 与 ~/.kube 导出文件<br/>普通文件"]
  end
  UI --> API --> SVC
  Agent["外部 Agent"] --> MCP --> MGR --> SVC
  SVC --> CORE
  SVC --> DB
  CORE --> EXP
```

## 运行边界

- **桌面壳层与界面** —— WebView 只从带随机令牌的本机回环地址加载界面。React 静态资源在构建时内嵌进二进制，由本地界面 / API 服务提供。使用 `--no-gui` 时，同一服务也可以在浏览器中访问。
- **界面 / API 服务** —— 仅监听 `127.0.0.1`，校验 `X-Keybox-Token`、拒绝非回环 `Host` 头并处理 `/api/*`。同一份 API 既服务桌面窗口，也服务自动化测试与脚本化操作。
- **独立 MCP 监听器** —— 运行在单独的固定端口（默认 `17321`，可用 `--mcp-port` 或 `KEYBOX_MCP_PORT` 修改），仅暴露 `/mcp` 与 `/mcp/auth/*`。它使用经审批发放的 Agent 令牌，拒绝浏览器 `Origin` / `Sec-Fetch-Site` 头与非 JSON POST，且不提供界面资源或 `/api/*`。
- **Service 业务层与核心模块** —— `src/core` 不依赖 HTTP / UI，包含保险库加密、密钥生命周期、主机与密码箱管理、libssh2 SSH / SFTP / SCP / 跳板 / 端口映射、系统 ssh 接管、Kubernetes 与 Pod 终端、代理与探测、MCP 授权、AI 预审核、Agent 配置注入与脱敏。
- **持久化** —— SQLite 使用 WAL 模式与 `0600` 权限，敏感字段使用 AES-256-GCM 加密。临时 kubeconfig 以 `0600` 写入数据目录并在使用后删除。导出到 `~/.ssh` 或 `~/.kube` 的文件是普通文件，不属于保险库隔离边界。

## 终端流式传输

内建 SSH 与 Pod 终端的输出通过 SSE（`text/event-stream`，每个事件为 base64 字节）从 C++ 推送到前端；终端输入与尺寸变化通过带令牌的 POST 请求回传。界面使用 `@xterm/xterm`、`@xterm/addon-fit` 与 `@xterm/addon-web-links` 渲染终端；SSH / SFTP / SCP 协议栈完全由系统 `libssh2` 实现。

## 目录结构

```text
keybox/
├── CMakeLists.txt
├── README.md / README.zh-CN.md / CHANGELOG.md
├── CONTRIBUTING.md / CODE_OF_CONDUCT.md / SECURITY.md（及 .zh-CN.md 中文镜像）
├── .github/workflows/          # CI 与发布工作流
├── docs/                       # 英文参考文档
│   └── zh-CN/                  # 简体中文镜像
├── wiki/                       # GitHub Wiki 源页面与图片
├── scripts/
│   ├── build.sh                # 构建界面、嵌入资源、编译并运行 C++ 测试
│   ├── test.sh                 # C++ 测试与 HTTP API 端到端测试
│   ├── embed_assets.mjs        # 生成内嵌 C++ 资源数组
│   └── package_macos.sh        # 构建并签名 build/Keybox.app
├── src/
│   ├── core/                   # 核心库，不依赖 HTTP / UI
│   ├── server/                 # HTTP 路由、令牌校验、静态资源
│   └── app/                    # 启动、WebView 壳层、macOS 状态栏
├── web/                        # React 19 + TypeScript + Vite 前端
├── tests/
│   ├── test_core.cpp           # C++ 单元与集成测试
│   └── e2e_api.mjs             # HTTP API 端到端测试
└── third_party/                # nlohmann/json、cpp-httplib、webview 及许可证
```

## 相关页面

- [开发与测试](Development-and-Testing-zh-CN)
- [安全模型](Security-zh-CN)
- [HTTP API 摘要](API-zh-CN)
- [第三方组件与许可](Third-Party-zh-CN)
- [功能概览](Features-zh-CN)
