[English](README.md) | **简体中文**

# Keybox · SSH 密钥管理

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C.svg)](docs/zh-CN/architecture.md)
[![React 19](https://img.shields.io/badge/React-19-61DAFB.svg)](web/package.json)

Keybox 是一个本地优先的桌面端 SSH 密钥与凭据管理工具：核心使用 **C++17 + SQLite + OpenSSL**，界面使用 **React + TypeScript**，通过原生 **WebView**（macOS WKWebView / Windows WebView2 / Linux WebKitGTK）承载。

所有私钥、密钥口令、主机登录密码、账号密码箱与 kubeconfig 都保存在本机加密保险库中，由主密码派生的密钥以 **AES-256-GCM** 做字段级加密。Keybox 的核心目标是**限制大模型 / 外部 Agent 获取密码与密钥本身**：凭据只进入进程内存中的受控连接，Agent 通过 MCP 只能请求执行明确列出的命令，全程不接触密钥与密码。需要与系统 `ssh` 共用时可按需导出标准 OpenSSH 格式私钥（带口令时使用 `bcrypt_pbkdf + aes256-ctr`）；导出文件是兼容用途的普通文件，**不属于保险库的安全边界**。

除管理功能外，还内置基于 **libssh2 + xterm.js** 的标签页式 SSH 客户端，可直接使用保险库中的凭据登录终端、浏览远程文件并通过 SCP 批量上传下载，并支持多级跳板、端口映射、Kubernetes Pod 终端与系统 `ssh` 命令接管。

## 核心特性

- **加密保险库** — 主密码经 scrypt 派生密钥，私钥、口令、密码、kubeconfig 与审计日志字段级加密；支持主密码更换全量重加密与 Touch ID 解锁。
- **密钥全生命周期** — 生成、导入、口令管理、临时密钥、到期清理、轮换、撤销与 `~/.ssh` 导出（自动更新 `~/.ssh/config`）。
- **远程主机与凭据** — 多地址探测、分组、活跃状态、跳板机关系链、MAC 自动识别与相同 MAC 合并、sudo 密码、系统代理与内网直连规则。
- **内建 SSH 客户端** — 多标签终端、SFTP / SCP 文件传输与拖放、主机密钥确认弹窗、通过密码部署公钥、本地端口映射（可持久自动恢复）。
- **Kubernetes 集群与 Pods** — `.kube` kubeconfig 结构化编辑与保险库加密、集群入口跳板隧道、Pod 卡片与内建 Pod 终端。
- **MCP 受控访问** — 独立固定端口提供 Streamable HTTP MCP 端点，Agent 必须按命令白名单获得授权（SSH 命令、单文件 SCP 上传 / 下载、kubectl、端口映射、密码箱获取），支持风险提示、AI 安全预审核、请求者指纹自动授权规则与跨重启复用。
- **系统 ssh 命令接管** — 通过本地 agent socket 与 askpass 助手让系统 `ssh` 按需使用保险库凭据，支持三层安全策略与终端会话审批。
- **AI 助手** — OpenAI 兼容大模型配置、安全预审核与终端 AI 助手（`execute_command` 工具调用，按审核结果自动执行或人工确认）。
- **界面锁定** — 无操作自动锁定、主密码 / Touch ID 解锁，锁定期间已授权的 MCP 调用继续运行。
- **密码箱** — 账号密码分组管理，密码二次确权后解密查看，全字段加密存储。

完整功能与行为约束见 [功能详解](docs/zh-CN/features.md)。

## 快速开始

依赖：C++17 编译器、CMake ≥ 3.20、OpenSSL ≥ 3、SQLite 3、libssh2 ≥ 1.11、Node.js ≥ 20（macOS 可用 `brew install cmake ninja openssl sqlite libssh2 node`）。

```bash
./scripts/build.sh          # 构建前端 → 嵌入资源 → 编译后端 → 运行 C++ 测试
./build/keybox            # 打开原生桌面窗口
./build/keybox --no-gui   # 仅启动本地服务，在浏览器中打开输出的 URL
```

macOS 可生成应用包：

```bash
./scripts/package_macos.sh
ditto build/Keybox.app /Applications/Keybox.app
open /Applications/Keybox.app
```

完整的构建、命令行参数、环境变量、跨平台说明与打包流程见 [开发与构建](docs/zh-CN/development.md)。

## 文档

| 文档 | 内容 |
| --- | --- |
| [功能详解](docs/zh-CN/features.md) | 全部模块的功能行为与约束 |
| [架构与目录结构](docs/zh-CN/architecture.md) | 进程架构、模块划分与目录说明 |
| [开发与构建](docs/zh-CN/development.md) | 依赖、构建、运行参数、环境变量、macOS 打包与前端开发 |
| [安全模型](docs/zh-CN/security.md) | 数据位置、保险库与字段级加密、OpenSSH 格式、锁定、接口防护与安全边界 |
| [SSH 客户端与连接](docs/zh-CN/ssh.md) | `~/.ssh` 导入、内建 SSH 客户端、系统 ssh 接管、MAC 合并 |
| [Kubernetes 与 kubeconfig](docs/zh-CN/kubernetes.md) | kubeconfig 保险库、集群跳板隧道、Pods 与 Pod 终端 |
| [MCP 接口](docs/zh-CN/mcp.md) | MCP 端点、命令白名单、授权弹窗、自动授权规则与风险提示 |
| [HTTP API 摘要](docs/zh-CN/api.md) | 界面 / MCP HTTP 端点与错误码 |
| [测试](docs/zh-CN/testing.md) | 测试命令与 C++ / 端到端 / 界面验证覆盖范围 |
| [已知限制](docs/zh-CN/limitations.md) | 平台、协议、安全边界与能力限制 |
| [第三方组件与许可](docs/zh-CN/third-party.md) | 依赖组件与许可证说明 |
| [English Documentation](docs/README.md) | English documentation |

Wiki 就绪页面（中英文）位于 [`wiki/`](wiki/Home-zh-CN.md)。

## 参与贡献

欢迎通过 Issue 报告问题或提交 Pull Request。开始之前请阅读 [贡献指南](CONTRIBUTING.zh-CN.md) 与 [行为准则](CODE_OF_CONDUCT.zh-CN.md)。安全问题请按 [安全策略](SECURITY.zh-CN.md) 私下报告，不要直接公开 Issue。

## 许可证

本项目基于 [MIT License](LICENSE) 发布，版权归 Keybox Contributors 所有。第三方组件许可见 [第三方组件与许可](docs/zh-CN/third-party.md)。
