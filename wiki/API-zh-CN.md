[English](API) | **简体中文**

# HTTP API 摘要

HTTP API 服务于桌面界面、自动化脚本与 MCP 桥接。完整参数、响应字段与错误码见 `docs/zh-CN/api.md`。

## 认证与响应信封

- 全部界面 / API 监听器仅绑定 `127.0.0.1`。
- 所有 `/api/*` 请求都必须携带本机 `X-Keybox-Token` 请求头与回环 `Host`。除 `GET /api/status` 与 `/api/vault/*` 外，其余接口要求保险库已解锁。
- 主界面锁定时仅允许 `GET /api/status`、`POST /api/ui/lock`、`POST /api/ui/unlock`、`POST /api/ui/unlock-biometric` 与 `POST /api/vault/lock`，其余接口（含审批接口）返回 423 `ui_locked`。
- `/api/*` 响应统一为 `{"ok":true,"data":...}` 或 `{"ok":false,"error":{"code","message"}}`。
- MCP 运行在独立的固定端口监听器上（默认 `http://127.0.0.1:17321`），返回 JSON-RPC 2.0 响应；`/mcp/auth/*` 使用与 `/api/*` 相同的信封且不要求界面令牌。

## 接口分组

| 领域 | 代表接口 |
| --- | --- |
| 状态、保险库与锁定 | `GET /api/status`；`POST /api/vault/setup` / `unlock` / `lock` / `change-password`；`POST /api/vault/unlock-biometric`；`POST /api/vault/biometric/enable` / `disable`；`POST /api/ui/lock` / `unlock` / `unlock-biometric`；`PUT /api/ui/settings` |
| 网络、代理与探测 | `GET/PUT /api/network/settings`；`GET/POST /api/proxies`；`PATCH/DELETE /api/proxies/:id`；`GET/PUT /api/host-probe/settings` |
| 系统 ssh 接管 | `GET /api/ssh-takeover/status`；`POST /api/ssh-takeover/enable` / `disable`；`GET /api/ssh-takeover/requests`；`POST /api/ssh-takeover/requests/:id/approve` / `deny` |
| 安全策略 | `GET /api/security-policies`；`PUT /api/security-policies/global`；`PUT /api/security-policies/groups/:id`；`PUT /api/security-policies/hosts/:id` |
| 密钥与导入 | `GET/POST /api/keys`；`GET/PATCH/DELETE /api/keys/:id`；`POST /api/keys/:id/passphrase` / `reveal-passphrase` / `rotate` / `revoke` / `export`；`DELETE /api/keys/:keyId/deployments/:depId`；`GET /api/ssh/scan`；`GET /api/ssh/known-hosts`；`POST /api/ssh/import`；`GET /api/ssh/hosts/scan`；`POST /api/ssh/hosts/import` |
| 主机与分组 | `GET/POST /api/hosts`；`GET/PATCH/DELETE /api/hosts/:id`；`/api/hosts/:id/reveal-password` / `test` / `deploy-key` / `connect`；`/api/hosts/merge-requests`；`GET/POST /api/host-groups`；`PATCH/DELETE /api/host-groups/:id`；`POST /api/host-groups/:id/hosts` / `jump-host` |
| 内建 SSH 终端与传输 | `GET/POST /api/ssh/sessions`；`POST /api/ssh/sessions/cancel`；`GET /api/ssh/host-key-requests`；`POST /api/ssh/host-key-requests/:id/approve` / `deny`；`GET/DELETE /api/ssh/sessions/:id`；`GET /api/ssh/sessions/:id/stream`；`POST /api/ssh/sessions/:id/input` / `resize`；`GET /api/ssh/sessions/:id/files`；`POST /api/ssh/sessions/:id/files/mkdir`；`POST /api/ssh/sessions/:id/transfers/upload` / `download`；`GET /api/ssh/sessions/:id/transfers`；`POST /api/ssh/sessions/:id/transfers/:jobId/cancel`；`POST /api/ssh/uploads`；`GET /api/ssh/local/files` |
| 密码箱与端口映射 | `GET/POST /api/passwords`；`GET/PATCH/DELETE /api/passwords/:id`；`POST /api/passwords/:id/reveal`；`GET /api/passwords/:id/access-events`；`GET/POST /api/password-groups`；`PATCH/DELETE /api/password-groups/:id`；`POST /api/password-groups/:id/entries`；`GET/POST /api/port-forwards`；`GET/PATCH/DELETE /api/port-forwards/:id`；`POST /api/port-forwards/:id/start` / `stop` |
| Kubernetes 与 Pods | `GET /api/kube/scan`；`GET /api/kube/configs`；`GET/PATCH/DELETE /api/kube/configs/:id`；`GET /api/kube/configs/:id/pods`；`POST /api/kube/configs/:id/pods/connect` / `sessions`；`GET /api/kube/pod-sessions`；`GET/DELETE /api/kube/pod-sessions/:id`；`GET /api/kube/pod-sessions/:id/stream`；`POST /api/kube/pod-sessions/:id/input` / `resize`；`POST /api/kube/configs/import`；`POST /api/kube/configs/:id/export` |
| MCP 授权与工具 | `POST /mcp`；`POST /mcp/auth/request`；`GET /mcp/auth/status`；`GET /api/mcp/info`；`GET /api/mcp/agents`；`POST /api/mcp/agents/inject`；`GET /api/mcp/requests`；`POST /api/mcp/requests/:id/approve` / `deny`；`GET /api/mcp/grants`；`POST /api/mcp/grants/:id/extend`；`DELETE /api/mcp/grants/:id`；`GET /api/mcp/auto-rules`；`POST /api/mcp/auto-rules/:id/extend`；`DELETE /api/mcp/auto-rules/:id` |
| 审计、AI 与安全预审核 | `GET /api/audit`；`GET /api/audit/requests`；`GET/PUT /api/ai/config`；`POST /api/ai/test` / `chat` / `review`；`GET /api/ai/tool-approvals`；`POST /api/ai/tool-approvals/decision` |

## MCP 工具

只有已批准命令列表中包含的工具才可通过 `/mcp` 使用：

- `list_hosts` —— 可按可选 `kind` 过滤，仅返回主机元数据。
- `ssh_exec` —— 精确匹配 `host_id`、命令原文与 `sudo` 标记。
- `scp_upload` / `scp_download` —— 单文件 SCP 传输，精确匹配 `host_id`、`local_path` 与绝对路径 `remote_path`；支持跳板链，拒绝本机符号链接 / 目录目标（上传需 SFTP + SCP，下载需 SCP）。
- `list_kube_configs` —— 返回 kubeconfig 摘要，不包含秘密正文。
- `kubectl` —— 精确匹配解析后的 `config_id` 与参数数组。
- `port_forward` / `port_forward_delete` —— 持久回环端口映射，仅创建者可删除。
- `get_password` —— 密码箱取密，按条目授权策略（`allow` / `approve` / `deny`）决定。

未授权工具返回 `-32002`；未列入白名单的命令返回 `-32004` 且不执行。

## 错误码

- 核心 / 保险库：`vault_locked`、`bad_password`、`passphrase_required`、`bad_passphrase`、`file_exists`、`file_modified`、`unsafe_path`、`conflict`、`not_found`、`invalid_input`、`invalid_state`。
- 内建 SSH / 传输 / 端口映射：`credentials_missing`、`jump_invalid`、`jump_tunnel_failed`、`connect_failed`、`handshake_failed`、`auth_failed`、`host_key_mismatch`、`host_unreachable`、`session_closed`、`cancelled`、`sftp_error`、`transfer_not_found`、`forward_port_in_use`。
- Kubernetes / Pods：`invalid_kubeconfig`、`kube_config_not_found`、`kubectl_failed`、`kubectl_timeout`、`terminal_failed`、`sudo_password_required`。
- 锁定 / 生物识别：`ui_locked`（423）、`biometric_unavailable`、`biometric_cancelled`、`biometric_failed`。
- MCP JSON-RPC：`-32700`、`-32600`、`-32601`、`-32602`、`-32000`、`-32001`、`-32002`、`-32003`、`-32004`。

## 相关页面

- [MCP](MCP-zh-CN)
- [架构与目录结构](Architecture-zh-CN)
- [安全模型](Security-zh-CN)
- [开发与测试](Development-and-Testing-zh-CN)
