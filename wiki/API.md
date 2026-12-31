**English** | [简体中文](API-zh-CN)

# HTTP API

The HTTP API serves the desktop UI, automation, and the MCP bridge. Full parameters, response fields, and error codes are in `docs/api.md`.

## Authentication and Envelopes

- All UI/API listeners bind `127.0.0.1` only.
- All `/api/*` requests require the local `X-Keybox-Token` header and a loopback `Host`. Endpoints other than `GET /api/status` and `/api/vault/*` require an unlocked vault.
- While the main UI is locked, only `GET /api/status`, `POST /api/ui/lock`, `POST /api/ui/unlock`, `POST /api/ui/unlock-biometric`, and `POST /api/vault/lock` are allowed; other APIs, including approvals, return 423 `ui_locked`.
- `/api/*` responses use `{"ok":true,"data":...}` or `{"ok":false,"error":{"code","message"}}`.
- MCP runs on a separate fixed-port listener (default `http://127.0.0.1:17321`) and returns JSON-RPC 2.0 responses. `/mcp/auth/*` uses the same envelope as `/api/*` without requiring the UI token.

## Endpoint Groups

| Area | Representative endpoints |
| --- | --- |
| Status, vault, locking | `GET /api/status`; `POST /api/vault/setup` / `unlock` / `lock` / `change-password`; `POST /api/vault/unlock-biometric`; `POST /api/vault/biometric/enable` / `disable`; `POST /api/ui/lock` / `unlock` / `unlock-biometric`; `PUT /api/ui/settings` |
| Network, proxies, and probing | `GET/PUT /api/network/settings`; `GET/POST /api/proxies`; `PATCH/DELETE /api/proxies/:id`; `GET/PUT /api/host-probe/settings` |
| System ssh takeover | `GET /api/ssh-takeover/status`; `POST /api/ssh-takeover/enable` / `disable`; `GET /api/ssh-takeover/requests`; `POST /api/ssh-takeover/requests/:id/approve` / `deny` |
| Security policies | `GET /api/security-policies`; `PUT /api/security-policies/global`; `PUT /api/security-policies/groups/:id`; `PUT /api/security-policies/hosts/:id` |
| Keys and imports | `GET/POST /api/keys`; `GET/PATCH/DELETE /api/keys/:id`; `POST /api/keys/:id/passphrase` / `reveal-passphrase` / `rotate` / `revoke` / `export`; `DELETE /api/keys/:keyId/deployments/:depId`; `GET /api/ssh/scan`; `GET /api/ssh/known-hosts`; `POST /api/ssh/import`; `GET /api/ssh/hosts/scan`; `POST /api/ssh/hosts/import` |
| Hosts and groups | `GET/POST /api/hosts`; `GET/PATCH/DELETE /api/hosts/:id`; `/api/hosts/:id/reveal-password` / `test` / `deploy-key` / `connect`; `/api/hosts/merge-requests`; `GET/POST /api/host-groups`; `PATCH/DELETE /api/host-groups/:id`; `POST /api/host-groups/:id/hosts` / `jump-host` |
| Built-in SSH terminals and transfers | `GET/POST /api/ssh/sessions`; `POST /api/ssh/sessions/cancel`; `GET /api/ssh/host-key-requests`; `POST /api/ssh/host-key-requests/:id/approve` / `deny`; `GET/DELETE /api/ssh/sessions/:id`; `GET /api/ssh/sessions/:id/stream`; `POST /api/ssh/sessions/:id/input` / `resize`; `GET /api/ssh/sessions/:id/files`; `POST /api/ssh/sessions/:id/files/mkdir`; `POST /api/ssh/sessions/:id/transfers/upload` / `download`; `GET /api/ssh/sessions/:id/transfers`; `POST /api/ssh/sessions/:id/transfers/:jobId/cancel`; `POST /api/ssh/uploads`; `GET /api/ssh/local/files` |
| Password vault and port forwarding | `GET/POST /api/passwords`; `GET/PATCH/DELETE /api/passwords/:id`; `POST /api/passwords/:id/reveal`; `GET /api/passwords/:id/access-events`; `GET/POST /api/password-groups`; `PATCH/DELETE /api/password-groups/:id`; `POST /api/password-groups/:id/entries`; `GET/POST /api/port-forwards`; `GET/PATCH/DELETE /api/port-forwards/:id`; `POST /api/port-forwards/:id/start` / `stop` |
| Kubernetes and Pods | `GET /api/kube/scan`; `GET /api/kube/configs`; `GET/PATCH/DELETE /api/kube/configs/:id`; `GET /api/kube/configs/:id/pods`; `POST /api/kube/configs/:id/pods/connect` / `sessions`; `GET /api/kube/pod-sessions`; `GET/DELETE /api/kube/pod-sessions/:id`; `GET /api/kube/pod-sessions/:id/stream`; `POST /api/kube/pod-sessions/:id/input` / `resize`; `POST /api/kube/configs/import`; `POST /api/kube/configs/:id/export` |
| MCP authorization and tools | `POST /mcp`; `POST /mcp/auth/request`; `GET /mcp/auth/status`; `GET /api/mcp/info`; `GET /api/mcp/agents`; `POST /api/mcp/agents/inject`; `GET /api/mcp/requests`; `POST /api/mcp/requests/:id/approve` / `deny`; `GET /api/mcp/grants`; `POST /api/mcp/grants/:id/extend`; `DELETE /api/mcp/grants/:id`; `GET /api/mcp/auto-rules`; `POST /api/mcp/auto-rules/:id/extend`; `DELETE /api/mcp/auto-rules/:id` |
| Audit, AI, and security review | `GET /api/audit`; `GET /api/audit/requests`; `GET/PUT /api/ai/config`; `POST /api/ai/test` / `chat` / `review`; `GET /api/ai/tool-approvals`; `POST /api/ai/tool-approvals/decision` |

## MCP Tools

Only tools included in the approved command list are available through `/mcp`:

- `list_hosts` — host metadata filtered by optional `kind`.
- `ssh_exec` — exact match on `host_id`, command text, and `sudo` flag.
- `scp_upload` / `scp_download` — single regular-file SCP transfer with exact `host_id`, `local_path`, and absolute `remote_path` match; jump chains supported, local symlink / directory targets rejected (upload requires SFTP + SCP; download requires SCP).
- `list_kube_configs` — kubeconfig summaries without secret bodies.
- `kubectl` — exact match on resolved `config_id` and argument array.
- `port_forward` / `port_forward_delete` — persistent loopback forwarding, with creator-only deletion.
- `get_password` — password-vault retrieval governed by per-entry policy (`allow` / `approve` / `deny`).

Unauthorized tools return `-32002`; commands outside the allowlist return `-32004` without execution.

## Error Codes

- Core / vault: `vault_locked`, `bad_password`, `passphrase_required`, `bad_passphrase`, `file_exists`, `file_modified`, `unsafe_path`, `conflict`, `not_found`, `invalid_input`, `invalid_state`.
- Built-in SSH / transfer / forwards: `credentials_missing`, `jump_invalid`, `jump_tunnel_failed`, `connect_failed`, `handshake_failed`, `auth_failed`, `host_key_mismatch`, `host_unreachable`, `session_closed`, `cancelled`, `sftp_error`, `transfer_not_found`, `forward_port_in_use`.
- Kubernetes / Pods: `invalid_kubeconfig`, `kube_config_not_found`, `kubectl_failed`, `kubectl_timeout`, `terminal_failed`, `sudo_password_required`.
- Lock / biometrics: `ui_locked` (423), `biometric_unavailable`, `biometric_cancelled`, `biometric_failed`.
- MCP JSON-RPC: `-32700`, `-32600`, `-32601`, `-32602`, `-32000`, `-32001`, `-32002`, `-32003`, `-32004`.

## Related Pages

- [MCP](MCP)
- [Architecture](Architecture)
- [Security](Security)
- [Development and Testing](Development-and-Testing)
