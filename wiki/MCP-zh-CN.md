[English](MCP) | **简体中文**

# MCP

完整细节见 `docs/zh-CN/mcp.md`、`docs/zh-CN/api.md`、`docs/zh-CN/limitations.md`。

> **为什么需要授权：** MCP 是 Agent 与基础设施之间的受控通道。Agent 风险模型与隔离层级见 [为管控 Agent 权限而生](Agent-Isolation-zh-CN)。

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/agent-isolation-zh-CN.svg" alt="Agent 风险与 Keybox 隔离边界" width="100%">
</p>

## 端点

- 独立固定端口 Streamable HTTP 监听器：`POST /mcp`，默认 `http://127.0.0.1:17321/mcp`，仅监听 `127.0.0.1`。
- 可用 `--mcp-port <N>` 或 `KEYBOX_MCP_PORT` 修改（`0` 为临时自动分配）；与界面 / API 随机端口分离，重启后 Agent 配置无需更改。
- 只暴露 `/mcp`、`/mcp/auth/request`、`/mcp/auth/status`；`GET /mcp` 返回 405。
- 拒绝非回环 `Host`（403 `forbidden_host`）、浏览器 `Origin` / `Sec-Fetch-Site`（403 `forbidden_origin`）与非 JSON POST（415 `unsupported_media_type`）。

## 授权模型

- 请求方式：不带令牌的 `initialize`（在 `params` 或 `params.authorization` 中提供 `commands`、`duration_seconds`、`fingerprint`），或 `POST /mcp/auth/request` 配合 `GET /mcp/auth/status` 轮询。
- `commands`：1–64 条明确命令；`duration_seconds`：60–604800 秒；`fingerprint`：去空白后 8–256 个可见 ASCII 字符，无空白 / 控制字符。
- 命令形式：`{"tool":"list_hosts"}`、`{"tool":"list_kube_configs"}`、`{"tool":"ssh_exec","host_id":1,"command":"uptime","sudo":false}`、`{"tool":"scp_upload","host_id":1,"local_path":"/abs/src.bin","remote_path":"/abs/dst.bin"}`、`{"tool":"scp_download","host_id":1,"remote_path":"/abs/src.bin","local_path":"/abs/dst.bin"}`、`{"tool":"kubectl","config_id":1,"args":["get","pods","-A"]}`、`{"tool":"port_forward",...}`、`{"tool":"port_forward_delete","id":1}`。`list_*` 可用工具名简写；`kubectl` 可用 `config` 选择器；命令在请求创建时即规范化、校验并去重。`scp_upload` / `scp_download` 要求存在的主机 ID 与绝对路径 `local_path` / `remote_path` 文件路径（控制字符、相对路径与目录式末尾斜杠会被拒绝）。
- 应用在前台时弹出全局授权弹窗（FIFO 队列，同一时刻一个弹窗）；MCP 页面待处理列表同步展示全部请求；关闭 / Esc 仅收起弹窗，不拒绝。
- 允许后发放仅保存在内存中的随机令牌（`keybox_mcp_…`），通过响应头 `Mcp-Session-Id` / `X-Keybox-Mcp-Token` / `X-Keybox-Mcp-Token-Expires` 返回；后续请求可用 `Authorization: Bearer`、`Mcp-Session-Id` 或 `X-Keybox-Mcp-Token`。
- 授权记录与自动授权规则持久化到 SQLite（令牌加密保存 + 不可逆哈希）；待处理请求仅内存保存；未过期授权与规则在重启并解锁保险库后继续有效；锁定保险库（`revoke_all`）会删除全部持久化记录。

## 命令白名单

- `tools/list` 只返回已批准命令涉及的 MCP 工具。
- `tools/call`：工具不在命令列表返回 `-32002`；具体命令不在白名单返回 `-32004` 且不执行。
- `ssh_exec` 要求 `host_id` + `command` 原文 + `sudo` 标记完全一致；`scp_upload` / `scp_download` 要求 `host_id` + `local_path` + `remote_path` 完全一致（仅绝对文件路径）；`kubectl` 要求解析后的 `config_id` + `args` 数组完全一致；`list_*` 要求列表包含该工具；`port_forward` / `port_forward_delete` 按映射 ID + 详情快照精确匹配，只有创建该映射的请求者指纹可删除（否则 `forbidden_creator`）。
- `ssh_exec` 复用内建 libssh2 客户端，走完整跳板链并校验 known_hosts；`scp_upload` / `scp_download` 同样通过受管 SSH 连接执行（支持跳板链与 known_hosts 校验；上传拒绝本机符号链接 / 目录并经 SFTP 创建远端父目录，下载拒绝写入本机符号链接 / 目录并覆盖已有普通文件，失败时清理未完成文件）；`kubectl` 使用 `<数据目录>/tmp/kube` 下临时 kubeconfig（`0600`，用后删除），禁止凭据覆盖参数与 `kubectl config view`，默认超时 30 秒（1–300）。
- `sudo: true` 以 `sudo -S -p '' -- sh -c '<command>'` 非交互执行，自动提供主机保存的 sudo 密码（否则密码主机回退登录密码，再否则 `sudo -n`）；密码不离开进程内存。

## 风险提示与 AI 预审核

- `risk` 对象：`{level, summary, high_count, medium_count, reasons:[{severity, code, title, detail, command_index?}]}`。
- 高风险示例：sudo / root、删除关键路径、`dd` / `mkfs`、重启关机、下载后管道执行 Shell、反弹 Shell、Fork 炸弹、`chmod -R 777`、敏感文件 / 私钥、破坏性 SQL / Redis、`kubectl delete/drain/replace --force`、读取 Secret、SCP 上传 / 下载、7 天有效期。
- 需注意示例：递归删除、服务重启、卸载软件包、上传 / 远程复制、`kubectl apply/patch/exec/cp`、超过 24 小时有效期、命令数量较多。
- 风险提示仅为辅助判断，不改变白名单，也不阻止执行。
- 配置并启用 OpenAI 兼容大模型安全预审核后，AI 的 `verdict` / `risk_level` 参与自动授权决策；审核失败始终暂停自动授权。

## 请求者指纹自动授权

- 原始指纹不落盘、不显示、不写入日志；仅保存 SHA-256 摘要用于匹配与规则持久化。
- 创建规则需在批准请求时传 `auto_approve: true` + `auto_approve_seconds`（60–86400，最长 24 小时），且请求携带客户端保管的 `auto_approval_key`（32–256 字符，服务端仅存摘要）。规则按指纹摘要 + 证明密钥摘要共同匹配。
- 规则记录精确命令范围与设备范围（`ssh:<id>` / `kube:<id>`）；后续请求只能复用已人工批准的命令（可为子集）与同一设备，否则转人工（`auto_approval_blocked_by_command_scope` / `auto_approval_blocked_by_device_scope`）。
- 风险过滤器开关：`auto_approve_allow_low_risk`（默认 true）、`auto_approve_allow_high_risk`（默认 false，同时覆盖中风险）；AI 可提高有效风险等级；AI 审核失败始终阻止自动授权。
- 自动批准令牌有效期最长 24 小时（超长截断，响应返回 `duration_seconds` 与 `requested_duration_seconds`）。
- 规则最长 24 小时，持久化并可随时撤销（`DELETE /api/mcp/auto-rules/:id`）；撤销规则不撤销已发放令牌。
- 仅锁定主界面（保险库仍解锁）时，安全策略「允许」与请求者指纹自动授权规则命中的新请求仍自动批准并发放令牌；仅需人工确认的请求进入待处理队列（不弹授权窗口），解锁主界面后处理。保险库完全锁定时一律拒绝且不暴露锁定状态。

## 主流 Agent 配置注入

- MCP 页面检测并合并写入 Keybox 端点：Claude Code、Qoder、Cursor、VS Code、GitHub Copilot CLI、Windsurf、Gemini CLI、OpenAI Codex CLI；保留原有其他服务器，原子写入，拒绝符号链接与非法文件。
- Claude Desktop 远程 MCP 通过 Connectors 配置，页面提供端点复制。

## 工具

`list_hosts`、`list_kube_configs`、`ssh_exec`、`scp_upload`、`scp_download`、`kubectl`、`port_forward`、`port_forward_delete`、`get_password` — 参数与响应字段见 `docs/zh-CN/api.md`。
