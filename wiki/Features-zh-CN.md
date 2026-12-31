[English](Features) | **简体中文**

# 功能概览

完整行为与约束见 `docs/zh-CN/features.md`。

## 保险库与密钥

- 主密码经 scrypt 派生（旧版 PBKDF2 自动升级）；私钥、口令、密码、kubeconfig、大模型 API Key、审计日志与 MCP 授权均使用 AES-256-GCM 字段级加密。
- 生成 Ed25519 / RSA 3072 / RSA 4096 / ECDSA P-256 / P-384 / P-521；口令自动生成、验证、修改、查看与清除。
- 临时密钥到期清理；轮换时迁移主机绑定并替换旧部署文件；撤销时保护被修改的部署文件。
- 导出到 `~/.ssh`（`0600` / `0644`）并自动更新 `~/.ssh/config` 绑定。

## 主机与密码箱

- 多地址主机（最多 16 个备用地址）逐地址探测、分组、活跃状态、排序与筛选。
- ICMP Ping 连通性检测；系统代理（SOCKS5 / HTTP CONNECT）与内网直连规则。
- 跳板机角色与多级跳板链（最多 8 级、自动防循环）、全局跳板机、MAC 自动识别与相同 MAC 合并提示。
- 主机 sudo 密码保存，供 MCP sudo 命令使用。
- 密码箱分组管理、全字段加密、查看密码前主密码二次确权。

## 内建 SSH 客户端

- libssh2 + xterm.js 标签页终端、SSE 流式传输、多会话并行、全屏模式与自动隐藏标签栏。
- 内置 known_hosts 数据库，未知 / 不匹配主机密钥弹出确认框。
- SFTP 浏览、SCP 批量上传 / 下载文件与目录树、拖放传输、本机目录面板。
- 通过密码经 SFTP 部署公钥，自动去重、保留权限并原子重命名。
- 本地端口映射与持久映射自动恢复。

## Kubernetes

- `.kube` kubeconfig 保险库：扫描、批量导入、导出、冲突确认。
- 结构化 kubeconfig 编辑器（集群 / 上下文 / 用户、嵌套字段、敏感字段打码、引用校验）。
- 集群入口卡片、跳板机 SSH 隧道与 `--tls-server-name` 证书校验保持。
- Pod 卡片与内建 Pod 终端（本地 PTY + SSE 运行 `kubectl exec -it`）。

## MCP 与 AI

- 独立固定端口 Streamable HTTP MCP 端点，明确命令白名单（SSH 命令、单文件 SCP 上传 / 下载、kubectl、端口映射、密码箱获取）、授权时长与应用内授权弹窗。
- 启发式风险提示与可选 AI 安全预审核；请求者指纹 + 证明密钥自动授权规则，带命令与设备范围约束。
- 主流 Agent 配置注入（Claude Code、Qoder、Cursor、VS Code、Copilot CLI、Windsurf、Gemini CLI、Codex CLI）。
- OpenAI 兼容大模型配置与终端 AI 助手（`execute_command` 工具调用与安全审核）。
- 活动日志与递归脱敏的请求审计日志。

## 界面

- 主密码 / Touch ID 解锁保险库、无操作自动锁定主界面、两级锁定模型。
- macOS 菜单栏后台驻留、待处理授权铃铛徽标与 Dock 跳动提醒。
- 各页面筛选与分组选择自动记忆。

更多细节见 [安全模型](Security-zh-CN)、[SSH 与终端](SSH-and-Terminal-zh-CN)、[Kubernetes](Kubernetes-zh-CN)、[MCP](MCP-zh-CN) 与 [已知限制](Limitations-zh-CN)。
