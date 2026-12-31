**English** | [简体中文](MCP-zh-CN)

# MCP

Full details: `docs/mcp.md`, `docs/api.md`, `docs/limitations.md`.

> **Why authorization exists:** MCP is the controlled channel between agents and your infrastructure. See [Built to Govern Agent Permissions](Agent-Isolation) for the agent risk model and isolation layers.

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/agent-isolation.svg" alt="Agent risk and Keybox isolation boundary" width="100%">
</p>

## Endpoint

- Standalone fixed-port Streamable HTTP listener: `POST /mcp`, default `http://127.0.0.1:17321/mcp`, bound to `127.0.0.1` only.
- Change with `--mcp-port <N>` or `KEYBOX_MCP_PORT` (`0` = temporary auto-assign); separate from the random UI/API port so agent configs survive restarts.
- Only `/mcp`, `/mcp/auth/request`, `/mcp/auth/status` are exposed; `GET /mcp` returns 405.
- Rejects non-loopback `Host` (403 `forbidden_host`), browser `Origin` / `Sec-Fetch-Site` (403 `forbidden_origin`), and non-JSON POSTs (415 `unsupported_media_type`).

## Authorization Model

- Requests must be tokenless `initialize` (with `commands`, `duration_seconds`, `fingerprint` in `params` or `params.authorization`) or `POST /mcp/auth/request` plus `GET /mcp/auth/status` polling.
- `commands`: 1–64 explicit entries. `duration_seconds`: 60–604800. `fingerprint`: trimmed 8–256 visible ASCII chars, no whitespace / control chars.
- Command forms: `{"tool":"list_hosts"}`, `{"tool":"list_kube_configs"}`, `{"tool":"ssh_exec","host_id":1,"command":"uptime","sudo":false}`, `{"tool":"scp_upload","host_id":1,"local_path":"/abs/src.bin","remote_path":"/abs/dst.bin"}`, `{"tool":"scp_download","host_id":1,"remote_path":"/abs/src.bin","local_path":"/abs/dst.bin"}`, `{"tool":"kubectl","config_id":1,"args":["get","pods","-A"]}`, `{"tool":"port_forward",...}`, `{"tool":"port_forward_delete","id":1}`. `list_*` accept plain tool name; `kubectl` accepts `config` selector; commands are validated and deduplicated up front.
- In-app global approval dialog appears when the app is in the foreground (FIFO queue, one dialog at a time); pending list on the MCP page mirrors all requests. Close / Esc only hides the dialog.
- Approving issues a random token held in memory (`keybox_mcp_…`) via response headers `Mcp-Session-Id` / `X-Keybox-Mcp-Token` / `X-Keybox-Mcp-Token-Expires`; subsequent calls use `Authorization: Bearer`, `Mcp-Session-Id`, or `X-Keybox-Mcp-Token`.
- Grant records and auto-approval rules persist in SQLite (tokens stored encrypted + irreversible hash); pending requests are memory-only; unexpired grants/rules survive restarts after vault unlock; locking the vault (`revoke_all`) deletes them all.

## Command Allowlist

- `tools/list` returns only tools referenced by approved commands.
- `tools/call`: tool not in commands → `-32002`; command not in allowlist → `-32004` without execution.
- `ssh_exec` matches `host_id` + `command` text + `sudo` flag exactly; `scp_upload` / `scp_download` match `host_id` + `local_path` + `remote_path` exactly (absolute file paths only); `kubectl` matches resolved `config_id` + `args` array exactly; `list_*` requires the tool in the list; `port_forward` / `port_forward_delete` match exact mapping ID + snapshot, delete allowed only for the creating requester fingerprint (`forbidden_creator` otherwise).
- `ssh_exec` runs through the built-in libssh2 client with full jump chain and known_hosts checks; `scp_upload` / `scp_download` also run through the managed SSH client with jump chains and known_hosts checks (upload rejects local symlinks / directories and creates remote parent directories via SFTP; download refuses local symlink / directory targets, overwrites regular local files, and cleans up partial files on failure); `kubectl` uses a temp kubeconfig under `<data-dir>/tmp/kube` (`0600`, deleted after run), forbids credential-override args and `kubectl config view`, defaults to 30s timeout (1–300).
- `sudo: true` runs `sudo -S -p '' -- sh -c '<command>'` non-interactively with host sudo password (or saved login password fallback, otherwise `sudo -n`); password never leaves process memory.

## Risk Hints and AI Pre-Review

- `risk` object: `{level, summary, high_count, medium_count, reasons:[{severity, code, title, detail, command_index?}]}`.
- High risk examples: sudo/root, critical deletes, `dd`/`mkfs`, reboot/shutdown, curl-to-shell, reverse shells, fork bombs, `chmod -R 777`, sensitive files/keys, destructive SQL/Redis, `kubectl delete/drain/replace --force`, reading Secrets, SCP upload/download, 7-day validity.
- Caution examples: recursive deletes, service restarts, package uninstall, uploads/remote copy, `kubectl apply/patch/exec/cp`, >24h validity, many commands.
- Advisory only; does not change allowlists or block execution.
- If an OpenAI-compatible LLM with security pre-review is enabled, its `verdict` / `risk_level` participate in auto-approval decisions; review errors pause auto-approval.

## Requester Fingerprint Auto-Approval

- Raw fingerprint never persisted, displayed, or logged; only SHA-256 digest stored for matching and rules.
- Rule creation requires approving a request with `auto_approve: true` + `auto_approve_seconds` (60–86400, max 24h) and a client-held `auto_approval_key` (32–256 chars; only digest stored). Rule matches fingerprint digest + proof-key digest.
- Rule records exact command scope and device scope (`ssh:<id>` / `kube:<id>`); follow-up requests may reuse only already-approved commands (subsets allowed) and same devices, otherwise fall back to manual approval (`auto_approval_blocked_by_command_scope` / `auto_approval_blocked_by_device_scope`).
- Risk filter switches: `auto_approve_allow_low_risk` (default true), `auto_approve_allow_high_risk` (default false; also covers medium); AI can raise effective risk; AI review error always blocks auto-approval.
- Auto-approved token validity is capped at 24h (`duration_seconds` truncated, `requested_duration_seconds` returned).
- Rules max 24h, persisted, revocable anytime (`DELETE /api/mcp/auto-rules/:id`); revocation does not revoke issued tokens.
- While the main UI is locked (vault still unlocked), allow security policies and requester-fingerprint auto-approval rules continue to auto-approve new requests and issue tokens; only requests needing manual approval queue as pending without dialogs and must be handled after UI unlock. While the vault is fully locked, all requests are denied without exposing lock state.

## Agent Config Injection

- MCP page detects and merges Keybox endpoint into Claude Code, Qoder, Cursor, VS Code, GitHub Copilot CLI, Windsurf, Gemini CLI, OpenAI Codex CLI; preserves other servers, atomic writes, rejects symlinks / invalid files.
- Claude Desktop remote MCP is configured via Connectors; endpoint copy is provided.

## Tools

`list_hosts`, `list_kube_configs`, `ssh_exec`, `scp_upload`, `scp_download`, `kubectl`, `port_forward`, `port_forward_delete`, `get_password` — see `docs/api.md` for parameters and response fields.
