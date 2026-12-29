[English](../architecture.md) | **简体中文**

# 架构与目录结构

```
┌────────────────────────────── Keybox 可执行文件 ──────────────────────────────┐
│                                                                                │
│  WebView 窗口 (webview.h)                                                       │
│    macOS: WKWebView · Windows: WebView2 · Linux: WebKitGTK                     │
│         │  http://127.0.0.1:<随机端口>/?token=<随机令牌>                        │
│         ▼                                                                      │
│  本地界面/API HTTP 服务 (cpp-httplib，仅监听 127.0.0.1)                         │
│    ├── 内嵌 React 静态资源 (构建时嵌入二进制)                                   │
│    └── /api/*  (校验 X-Keybox-Token 与 Host，CSP 禁止外部资源)                │
│                                                                                │
│  Agent ──▶ http://127.0.0.1:<固定 MCP 端口，默认 17321>/mcp、/mcp/auth/*        │
│    └── 独立 MCP HTTP 监听器 (cpp-httplib，仅监听 127.0.0.1，校验 Host)          │
│         ▼                                                                      │
│  Service 业务层 (src/core/service.*) + McpManager (src/core/mcp.*)              │
│    ├── Vault：scrypt 派生主密钥（旧库 PBKDF2 自动升级）+ AES-256-GCM 逐字段加密  │
│    ├── sshkey：OpenSSH 密钥生成 / 解析 / 口令加解密 / PEM 转换                  │
│    ├── Lifecycle：到期清理线程 + 查询时校验                                     │
│    ├── ssh_client：libssh2 会话 / PTY / 跳板隧道 / SFTP / SCP / 公钥部署 / 端口映射 / 远程命令执行 │
│    ├── mcp：授权请求与授权管理（仅内存）/ JSON-RPC / 工具分发 / 受控 kubectl     │
│    └── 文件操作：O_NOFOLLOW 写入、权限控制、哈希校验清理                        │
│         ▼                                                                      │
│  SQLite (WAL, 0600)   ~/.ssh 导出文件   审计日志                                │
│                                                                                │
└────────────────────────────────────────────────────────────────────────────────┘
```

- WebView 只负责加载本机回环地址上的界面；界面与核心之间通过带令牌的 JSON API 通信，因此也可以 `--no-gui` 启动后在浏览器中访问。
- 内建 SSH 终端的输出通过 SSE（chunked `text/event-stream`，事件内为 base64 字节）从 C++ 推送到前端，输入与窗口尺寸变化通过带令牌的 POST 请求回传；终端渲染使用 `@xterm/xterm` + `@xterm/addon-fit` + `@xterm/addon-web-links`，SSH / SFTP / SCP 协议栈完全由系统 `libssh2` 实现。
- 同一份 API 既服务桌面窗口，也方便自动化测试与脚本化运维。
- MCP 接口运行在**独立的固定端口监听器**上（默认 `127.0.0.1:17321`，可用 `--mcp-port` 或 `KEYBOX_MCP_PORT` 修改），与界面/API 的随机端口（`--port`）分离：界面 `/api/*` 仅接受带界面令牌的请求并校验 Host；MCP 监听器只暴露 `/mcp` 与 `/mcp/auth/*`，`/mcp` 使用独立的 Agent 临时令牌（由应用内弹窗授权发放，授权与明确的命令列表、授权时长绑定），`/mcp/auth/request` 与 `/mcp/auth/status` 仅用于本机回环上的授权引导；MCP POST 端点拒绝任何带浏览器 `Origin` / `Sec-Fetch-Site` 的请求并强制 `Content-Type: application/json`；MCP 授权记录与自动授权规则持久化到本机 SQLite 以支持跨重启复用（令牌原始值仅以保险库密钥加密保存、鉴权使用不可逆哈希；自动授权规则仅保存不可逆指纹摘要与客户端证明密钥摘要），待处理请求仅保存在内存中。

## 目录结构

```
keybox/
├── CMakeLists.txt
├── LICENSE / README.md / README.zh-CN.md / CHANGELOG.md
├── CONTRIBUTING.md / CODE_OF_CONDUCT.md / SECURITY.md（及 .zh-CN.md 中文镜像）
├── .github/
│   ├── workflows/ci.yml      # macOS 构建 + 测试 / Linux 与 Windows 构建检查
│   ├── ISSUE_TEMPLATE/       # Issue 模板
│   └── PULL_REQUEST_TEMPLATE.md
├── docs/                     # 英文文档：架构、开发、安全、SSH、Kubernetes、MCP、API、测试、限制等
│   └── zh-CN/                # 简体中文镜像文档
├── wiki/                     # GitHub Wiki 就绪页面（英文 + -zh-CN 中文页面、侧边栏与页脚）
├── scripts/
│   ├── build.sh              # 构建前端 → 嵌入资源 → 编译后端 → 运行 C++ 测试
│   ├── test.sh               # 运行 C++ 核心测试与 HTTP API 端到端测试
│   ├── embed_assets.mjs      # 把 web/dist 生成为 C++ 字节数组
│   └── package_macos.sh      # 生成并签名 build/Keybox.app
├── src/
│   ├── core/                 # 核心库（不依赖 HTTP / UI）
│   │   ├── crypto.*          # AES-256-GCM、scrypt / PBKDF2、随机数、口令生成、安全擦除
│   │   ├── bcrypt_pbkdf.*    # OpenSSH 兼容的 bcrypt_pbkdf（OpenBSD Blowfish 表）
│   │   ├── sshkey.*          # OpenSSH 密钥生成、解析、口令重加密、PEM 导入
│   │   ├── sshconfig.*       # ~/.ssh/config（含 Include）与 known_hosts 解析
│   │   ├── ssh_takeover.*    # 系统 ssh 接管：agent socket、ssh 包装脚本与 askpass 助手
│   │   ├── terminal.*        # SSH 命令构造、shell 转义、跨平台终端启动脚本
│   │   ├── ssh_client.*      # 内建 SSH 客户端：libssh2 会话、PTY、多级跳板隧道、SFTP、SCP、公钥部署、端口映射、known_hosts
│   │   ├── database.*        # SQLite 封装与库表结构
│   │   ├── fsutil.*          # 安全文件读写（不跟随符号链接）、权限、哈希
│   │   ├── kubeconfig.*      # kubeconfig YAML/JSON 摘要解析与结构化编辑（当前上下文集群 / server）
│   │   ├── kube_ops.*        # 集群入口 kubectl 执行、Pod 列表探测 / 解析、Pod 终端连接
│   │   ├── pod_terminal.*    # 内建 Pod 终端会话：本地 PTY forkpty + kubectl exec + SSE 流 / 输入 / 尺寸
│   │   ├── platform_auth.*   # 平台生物识别：macOS LocalAuthentication / LocalAuthenticationEmbeddedUI（非 macOS 为不可用桩）
│   │   ├── app_attention.*   # 待处理 MCP 授权时的原生应用提醒（macOS）
│   │   ├── proc.*            # 子进程执行（argv、超时终止、输出截断）
│   │   ├── mcp.*             # MCP Streamable HTTP 端点、弹窗授权请求 / 令牌管理、工具分发、内部 kubectl 进程
│   │   ├── ai.*              # OpenAI 兼容大模型配置、安全预审核、终端 AI 助手对话
│   │   ├── agent_config.*    # 主流 Agent 的 MCP 配置检测与注入
│   │   ├── netprobe.*        # ICMP Ping / 经系统代理 TCP 探测与本机内网网段识别
│   │   ├── proxy.*           # 系统代理识别、SOCKS5 / HTTP CONNECT 传输
│   │   ├── redact.*          # 请求日志与命令文本脱敏
│   │   ├── error.h           # 统一错误类型与错误码
│   │   └── service.*         # 保险库、密钥生命周期、主机、密码箱、导入导出、审计
│   ├── server/
│   │   ├── api.*             # HTTP 路由、令牌校验、静态资源服务
│   │   └── embedded_assets.h # 内嵌资源接口
│   └── app/
│       ├── main.cpp          # 启动、参数解析、信号与生命周期
│       ├── gui.*             # WebView 桌面窗口与 macOS 状态栏
│       └── app_icon_data.h   # 内嵌 1024px 应用图标
├── web/                      # React 19 + TypeScript + Vite
│   ├── src/pages/            # 保险库锁屏、界面锁屏、总览、密钥、远程主机、密码箱、Kubernetes（集群 + Pods）、端口映射、SSH 终端、MCP 接口、活动日志、设置
│   ├── src/components/       # 抽屉、弹窗、基础组件、主机/密钥导入弹窗、文件传输面板、部署公钥弹窗、MCP 授权弹窗、kubeconfig 编辑器、安全策略编辑器
│   ├── src/lib/              # 时间/状态格式化、前端口令生成、SSH 文件/拖放辅助、状态持久化与生物识别 hook
│   └── src/styles.css        # 设计系统（暖纸底色 + 墨色侧栏 + 黄铜强调色）
├── tests/
│   ├── test_core.cpp         # C++ 单元/集成测试（含真实 ssh-keygen、sshd 互操作）
│   └── e2e_api.mjs           # 启动真实进程的 HTTP API 端到端测试（含真实 sshd 会话/传输）
└── third_party/              # nlohmann/json、cpp-httplib、webview 及许可证
```
