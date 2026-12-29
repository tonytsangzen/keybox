[English](Home) | **简体中文**

# Keybox Wiki

Keybox 是一个本地优先的桌面端 SSH 密钥与凭据管理工具：核心使用 **C++17 + SQLite + OpenSSL**，界面使用 **React + TypeScript**，通过原生 **WebView**（macOS WKWebView / Windows WebView2 / Linux WebKitGTK）承载。

核心目标是**限制大模型与外部 Agent 获取密码和密钥本身**：凭据保存在加密保险库中，只进入进程内存中的受控连接；Agent 通过 MCP 只能请求执行明确批准的命令，全程不接触密钥与密码。

## Wiki 页面

| 页面 | 内容 |
| --- | --- |
| [快速开始](Getting-Started-zh-CN) | 依赖、构建、运行参数、macOS 应用打包、首次使用 |
| [功能概览](Features-zh-CN) | 保险库、密钥、主机、SSH 客户端、密码箱、Kubernetes、MCP、AI 助手 |
| [安全模型](Security-zh-CN) | 加密、数据位置、锁定、生物识别、安全边界 |
| [SSH 与终端](SSH-and-Terminal-zh-CN) | `~/.ssh` 导入、内建 SSH 客户端、跳板机、端口映射、系统 ssh 接管 |
| [Kubernetes](Kubernetes-zh-CN) | kubeconfig 保险库、集群入口、Pods、内建 Pod 终端 |
| [MCP](MCP-zh-CN) | 固定端口端点、命令白名单、授权弹窗、风险提示、自动授权 |
| [开发与测试](Development-and-Testing-zh-CN) | 模块架构、构建、C++ 与端到端测试、贡献方式 |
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
