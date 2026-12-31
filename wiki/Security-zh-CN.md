[English](Security) | **简体中文**

# 安全模型

完整细节见 `docs/zh-CN/security.md`、`docs/zh-CN/ssh.md`、`docs/zh-CN/mcp.md`、`docs/zh-CN/kubernetes.md`、`docs/zh-CN/limitations.md`。

## 安全边界

- Keybox 的核心目标是限制大模型 / 外部 Agent 获取密码、私钥与 kubeconfig 凭据。凭据只在进程内存中的受控连接内使用；Agent 通过 MCP 只能请求执行明确列入白名单的命令。
- 导出到 `~/.ssh`、`~/.kube` 或写入 `~/.ssh/config` 的文件是普通文件，同用户进程与 AI Agent 可读，**不属于保险库安全边界**。需要限制 Agent 获取凭据时请保持密钥留在保险库，只通过内建终端或 MCP 白名单操作。
- 主密码遗失无法恢复；仅支持单机单用户，不做跨设备同步。

## Agent 威胁模型与隔离必要性

Keybox 为管控不可信或被攻陷的 Agent 能访问什么、能做什么而生：凭据留在加密保险库中，Agent 只能请求明确批准的命令，执行只在受控进程内存内完成。主要风险包括提示注入 / 越权指令、密钥与令牌外泄、横向移动 / 破坏性误操作，以及缺少审计。完整图示、风险表、四层隔离与威胁模型见 [为管控 Agent 权限而生](Agent-Isolation-zh-CN)。

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/agent-isolation-zh-CN.svg" alt="Agent 风险与 Keybox 隔离边界" width="100%">
</p>

## 数据位置

| 平台 | 默认数据目录 |
| --- | --- |
| macOS | `~/Library/Application Support/Keybox` |
| Linux | `$XDG_DATA_HOME/keybox` 或 `~/.local/share/keybox` |
| Windows | `%APPDATA%\Keybox` |

数据目录 `0700`，数据库 `keybox.db` `0600`，启用 WAL 与 `PRAGMA secure_delete = ON`。

## 加密

- 主密码经 scrypt（`N=131072, r=8, p=1`、16 字节随机盐）派生 32 字节密钥；至少 12 个字符，拒绝常见弱口令。
- 旧版 PBKDF2-HMAC-SHA256 保险库在成功解锁时自动升级；升级失败回退旧密钥，不阻塞解锁。
- 私钥、口令、主机 / sudo 密码、密码箱、kubeconfig、审计与请求日志、大模型配置、MCP 授权与规则均使用字段级 AES-256-GCM（`v1:<nonce>:<ct+tag>`）；等值查询字段使用确定性密文（`v1d:`），其余随机 nonce。
- 更换主密码时在事务内重新加密全部密文。
- 结构列（ID、时间戳、端口、计数、状态枚举、文件哈希等）保持明文；SQLite 加密是应用层字段级加密，不是 SQLCipher 整库加密。

## 两级锁定

- **锁定保险库**（`POST /api/vault/lock`）：清除内存主密钥、关闭 SSH / Pod 会话与隧道、撤销全部 MCP 授权并删除持久化规则。
- **锁定主界面**（`POST /api/ui/lock`）：仅隐藏主界面；保险库仍解锁，已授权 MCP 调用继续运行；安全策略「允许」与请求者指纹自动授权规则命中的新请求仍自动批准，需人工确认的请求转为待处理且不弹窗；管理 API 返回 423 `ui_locked`。
- 无操作自动锁定（`auto_lock_seconds`，默认 900，0 关闭）。
- macOS Touch ID 支持解锁主界面与保险库（包装密钥保存在登录钥匙串，包装密文保存在数据库 meta）。

## 文件与接口防护

- 私钥 `0600`、公钥 `0644`、新建 `~/.ssh` `0700`；使用 `O_NOFOLLOW` 写入；即使 `overwrite=true` 也拒绝符号链接 / 非普通文件。
- 被修改的部署文件保留并警告；强制移除仅删除普通文件。
- HTTP 仅绑定 `127.0.0.1`；`/api/*` 校验 `X-Keybox-Token` 与 `Host`；严格 CSP（`default-src 'self'`）。
- 活动日志、请求审计日志与错误信息不写入任何私钥、口令、密码、令牌、原始请求者指纹或 kubeconfig 正文；载荷递归脱敏，凭据模式替换为 `[REDACTED]`。
- MCP 端点拒绝浏览器 `Origin` / `Sec-Fetch-Site`，要求 JSON 内容类型，并在每次工具调用时强制校验命令白名单；MCP SCP 工具要求精确绝对路径、拒绝本机符号链接 / 目录目标，且审计日志不记录凭据或文件内容。

## 报告漏洞

请勿公开提交 Issue。按 `SECURITY.zh-CN.md` 使用 GitHub 私密漏洞报告渠道。
