[English](Home) | **简体中文**

# Keybox Wiki

核心目标是**限制大模型与外部 Agent 获取密码和密钥本身**：凭据保存在加密保险库中，只进入进程内存中的受控连接；Agent 通过 MCP 只能请求执行明确批准的命令，全程不接触密钥与密码。

## 为管控 Agent 权限而生

Keybox 的目标不是让 Agent 更强，而是让大模型与外部 Agent 能够**使用**受控的 SSH / Kubernetes 能力，却始终**拿不到**凭据本身。私钥、口令、主机密码与 kubeconfig 保存在本机加密保险库中，只进入受控的内存连接；Agent 只能请求执行明确列出的具名命令，并只收到执行输出。

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/agent-isolation-zh-CN.svg" alt="Agent 风险与 Keybox 隔离边界" width="100%">
</p>

Keybox 是一个本地优先的桌面端 SSH 密钥与凭据管理工具：核心使用 **C++17 + SQLite + OpenSSL**，界面使用 **React + TypeScript**，通过原生 **WebView**（macOS WKWebView / Windows WebView2 / Linux WebKitGTK）承载。

| Agent 风险 | Keybox 的隔离方式 |
| --- | --- |
| 提示注入与越权指令 | 明确命令白名单、精确匹配、人工审批；未列入命令返回 `-32004` 不执行 |
| 密钥与令牌外泄 | 私钥、密码与 kubeconfig 留在 AES-256-GCM 保险库，不返回给 Agent |
| 横向移动与破坏性误操作 | 设备范围、sudo 标记匹配、风险提示、AI 安全预审核 |
| 缺少审计 | 脱敏活动 / 请求日志、明确授权记录；锁定保险库即撤销令牌 |

完整的 Agent 风险模型与四层隔离说明见 [为管控 Agent 权限而生](Agent-Isolation-zh-CN)。

<blockquote>
<p><strong>边界说明：</strong> 导出到 <code>~/.ssh</code>、<code>~/.kube</code> 或写入 <code>~/.ssh/config</code> 的文件是普通文件，同用户进程与 Agent 仍可读取，不属于保险库的隔离边界。</p>
</blockquote>

## UI 界面一览

Keybox 以原生桌面应用运行：左侧为深色导航栏，右侧为浅色工作区。所有截图均使用合成演示数据。

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-dashboard.png" alt="Keybox 工作台总览：保险库摘要、活跃密钥、主机、轮换提醒与最近活动" width="100%">
</p>

**工作台总览** —— 一眼查看活跃密钥、远程主机、临时密钥倒计时、轮换提醒与最近活动。

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-mcp-dialog.png" alt="Keybox MCP 客户端授权弹窗：请求命令列表、风险提示与授权时长" width="100%">
</p>

**受控 Agent 访问** —— 每次 MCP 授权请求都会展示精确命令列表、风险提示与授权时长，确认后才会执行。

完整界面导览见 [UI 界面概览](UI-Overview-zh-CN)：锁屏、密钥、远程主机、密码箱、Kubernetes、内建 SSH 终端、端口映射、MCP 与三层安全策略。

## Wiki 页面

| 页面 | 内容 |
| --- | --- |
| [快速开始](Getting-Started-zh-CN) | 依赖、构建、运行参数、macOS 应用打包、首次使用 |
| [功能概览](Features-zh-CN) | 保险库、密钥、主机、SSH 客户端、密码箱、Kubernetes、MCP、AI 助手 |
| [UI 界面概览](UI-Overview-zh-CN) | 界面截图导览：锁屏、工作台、密钥、主机、密码箱、Kubernetes、终端、端口映射、MCP、安全策略 |
| [Agent 权限与隔离](Agent-Isolation-zh-CN) | 为什么项目为管控 Agent 权限而生：风险、威胁模型与四层隔离 |
| [架构与目录结构](Architecture-zh-CN) | 单进程运行边界、模块职责、终端流式传输与目录结构 |
| [安全模型](Security-zh-CN) | 加密、数据位置、锁定、生物识别、安全边界 |
| [SSH 与终端](SSH-and-Terminal-zh-CN) | `~/.ssh` 导入、内建 SSH 客户端、跳板机、端口映射、系统 ssh 接管 |
| [Kubernetes](Kubernetes-zh-CN) | kubeconfig 保险库、集群入口、Pods、内建 Pod 终端 |
| [MCP](MCP-zh-CN) | 固定端口端点、命令白名单、授权弹窗、风险提示、自动授权 |
| [HTTP API 摘要](API-zh-CN) | 认证方式、响应信封、界面 / MCP 接口分组与错误码 |
| [开发与测试](Development-and-Testing-zh-CN) | 模块架构、构建、C++ 与端到端测试、贡献方式 |
| [测试](Testing-zh-CN) | 测试命令、核心与端到端覆盖、CI 与界面验证 |
| [第三方组件与许可](Third-Party-zh-CN) | 内置依赖、许可证与运行时系统库 |
| [已知限制](Limitations-zh-CN) | 平台限制、协议支持、已知边界 |

英文页面使用不带后缀的页面名（见 [Home](Home)）。

## 快速构建

```bash
./scripts/build.sh          # 构建前端、嵌入资源、编译后端并运行 C++ 测试
./build/keybox            # 打开桌面窗口
./build/keybox --no-gui   # 仅启动本地服务
```

依赖：C++17 编译器、CMake ≥ 3.20、OpenSSL ≥ 3、SQLite 3、libssh2 ≥ 1.11、Node.js ≥ 20。

## 详细文档

仓库内包含完整参考文档：

- 英文：`docs/`（features、architecture、development、security、ssh、kubernetes、mcp、api、testing、limitations、third-party）
- 简体中文：`docs/zh-CN/`

## 贡献与安全

- 贡献前请阅读 `CONTRIBUTING.md` 与 `CODE_OF_CONDUCT.md`。
- 安全问题请按 `SECURITY.md` 私下报告，不要公开提交 Issue。
