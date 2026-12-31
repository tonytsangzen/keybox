[English](CHANGELOG.md) | **简体中文**

# 更新日志

本项目的所有重要变更都记录在此文件中。

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Added

- **MCP SCP 文件传输**：新增受控 `scp_upload` / `scp_download` MCP 工具，单文件传输、精确主机与绝对路径白名单、支持跳板链、拒绝符号链接 / 目录目标、高风险提示以及 `mcp.scp_upload` / `mcp.scp_download` 审计事件。

## [1.0.0] - 2026-12-30

首个公开版本。

### Added

- **保险库与加密**：scrypt 主密码派生、AES-256-GCM 字段级加密、PBKDF2 旧库自动升级、主密码更换全量重加密、Touch ID 解锁与主界面自动锁定。
- **密钥管理**：Ed25519 / RSA / ECDSA 密钥生成、口令管理、临时密钥到期清理、轮换与撤销、`~/.ssh` 扫描导入、导出并自动更新 `~/.ssh/config`。
- **远程主机**：多地址登记与探测、分组与筛选排序、活跃状态、跳板机角色与多级跳板链、系统代理与内网直连、MAC 自动识别与相同 MAC 合并、sudo 密码保存。
- **内建 SSH 客户端**：libssh2 + xterm.js 多标签终端、known_hosts 弹窗确认、SFTP / SCP 文件传输与拖放、通过密码部署公钥、本地端口映射持久恢复。
- **Kubernetes**：`.kube` kubeconfig 加密保险库、结构化编辑、集群入口跳板隧道、Pod 卡片探测与内建 Pod 终端。
- **MCP 受控访问**：独立固定端口 Streamable HTTP 端点、命令白名单授权、应用内授权弹窗、风险提示、AI 安全预审核、请求者指纹自动授权规则、主流 Agent 配置注入、跨重启授权持久化。
- **系统 ssh 接管**：本地 agent socket 签名、PATH 包装脚本与 askpass 密码认证、三层安全策略与终端会话审批。
- **AI 助手**：OpenAI 兼容大模型配置、安全预审核与终端 AI 助手工具调用。
- **密码箱**：分组管理、字段级加密与二次确权查看。
- **可观测性**：活动日志与递归脱敏的请求审计日志。
- **交付**：macOS `.app` 打包脚本、C++ 核心测试与 HTTP API 端到端测试。

### Documentation

- 开源项目文档体系：`docs/` 英文主文档与 `docs/zh-CN/` 简体中文镜像（功能、架构、开发、安全、SSH、Kubernetes、MCP、API、测试、限制、第三方许可），`wiki/` GitHub Wiki 就绪页面（中英文、侧边栏与页脚），以及开源社区配套文件。
