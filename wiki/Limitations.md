**English** | [简体中文](Limitations-zh-CN)

# Limitations

Full list: `docs/limitations.md`.

## Platform

- Built-in jump-chain tunnels are not implemented on Windows (`jump_unsupported`); POSIX platforms use socketpair bridging.
- Full build, unit tests, end-to-end tests, and UI verification were done on macOS (arm64); Windows / Linux paths are implemented but not tested locally on those systems.
- App icon, menu-bar status item, and background residency after closing the window exist only in the macOS AppKit backend; Windows / Linux keep original WebView window behavior.
- Touch ID unlock is macOS only. MCP `kubectl` local process execution uses POSIX `fork`/`poll` and is unsupported on Windows (`not_supported`).
- System ssh takeover supports macOS / Linux direct hosts only.

## SSH and Files

- No SSH agent forwarding or X11 forwarding; password auth does not handle one-time codes or MFA prompts (repeats saved password).
- Port forwarding is local only (`-L`, `127.0.0.1`); no remote forwarding (`-R`) or SOCKS dynamic proxy (`-D`). Each inbound connection opens a new SSH connection.
- Public-key deployment supports login-password auth only, requires direct reachability and SFTP subsystem; does not modify remote `sshd_config` or existing permissions.
- SFTP / SCP transfers require server SFTP / SCP subsystems; upload staging capped by 2GB HTTP payload; jobs run sequentially.
- Host import skips `Match` blocks, hashed `known_hosts` hostnames, and `IdentityFile` outside the SSH directory; imported encrypted keys without passphrase stay "passphrase unverified".
- Jump relationships are a single chain per host (max 8, no cycles). `ssh -J` cannot specify per-hop `-i`.
- Probe-failed hosts block new sessions and deployments; internal hosts reachable only via jumps need system proxy or unknown/successful probe state.
- MAC auto-analysis runs only after built-in SSH auth, relies on `sh` plus `ifconfig` / `ip` / `sysfs`, takes first non-zero MAC; merge requests and suppression are memory-only.
- Managed `~/.ssh/config` updates are append/prepend only and are not automatically cleaned on key removal/rotation; `Include` files are not edited.

## Vault and Data

- SQLite encryption is application-layer field-level encryption, not SQLCipher: structural columns remain plaintext; deterministic fields leak equality; anyone with the unlocked master key or process memory can decrypt.
- Lost master password cannot be recovered; single-machine single-user; no cross-device sync.
- Exports to `~/.ssh`, `~/.kube`, `~/.ssh/config` are ordinary files readable by same-user processes / agents — not a security boundary.
- Legacy plaintext databases are migrated on unlock; copies made before migration may contain plaintext.

## Kubernetes

- One card per kubeconfig current context; other contexts in the same file require separate import.
- Built-in YAML parser covers a common kubeconfig subset; comments / blank lines / key order are not preserved on structured save; multi-document YAML, anchors/aliases, custom tags, non-JSON-compatible flow YAML unsupported (`invalid_kubeconfig`).
- Structured save does not validate certificate / token validity; duplicate content returns `conflict`.
- `GET /api/kube/configs/:id` returns all credentials to unlocked UI sessions for editing — avoid shared screens.
- Pods page queries all namespaces with fixed fields; no logs, events, workload delete/restart, or namespace filter; pod terminal requires local `kubectl` and `sh`/`bash` in container; no file transfer panel for pods.
- Local auth plugins (`exec` / `auth-provider`) are blocked with 409 `kube_local_auth_forbidden`.
- Jump-host cluster access needs a resolvable `server` hostname covered by certificate; tunnel lives only in Keybox process.

## MCP

- Default fixed port `17321` only one Keybox instance at a time; startup fails if occupied (no silent fallback).
- Tools only: no resources / prompts / sampling / elicitation; single JSON-RPC object per request (no batch); no server-initiated GET SSE; `initialize` waits up to 180s for dialog approval (occupies one worker thread).
- Pending requests memory-only; grants/rules persisted in SQLite, cleared by vault lock / `revoke_all`.
- Exact command matching only: no wildcards, regex, or prefix authorization; new commands need a new approval.
- Fingerprint is self-reported with no server-side identity verification; other processes knowing the same fingerprint are auto-approved while a rule is active. Only enable for trusted requesters with short windows.
- Auto-approval rules are bounded by saved command and device scopes and capped at 24 hours; revoking a rule does not revoke issued tokens.
- Risk hints are heuristic (shell tokenization / keywords; kubectl lexical subcommands), may false-positive or miss, are advisory only, and do not block execution.
- Raw tokens / raw fingerprints never touch disk (only encrypted tokens and irreversible digests); offline digest comparison is possible by local DB readers, so use high-entropy fingerprints.
- MCP sudo is non-interactive (`sudo -S` / `sudo -n`); no TTY, one-time passwords, or MFA.
- MCP `scp_upload` / `scp_download` transfer one regular local file per call with exact absolute paths; upload needs SFTP + SCP (rejects local symlinks/directories), download needs SCP (refuses local symlink/directory targets, overwrites regular files); transfers are synchronous and audit logs omit local paths and file contents.

## UI and AI

- UI lock is UI-layer only: master key stays in memory and authorized MCP continues; requires "Lock Vault" / "Fully lock vault" to clear keys and revoke grants.
- Auto-lock is driven by UI idle events; throttled WebViews may lock on the next timer callback. API range 1–86400 seconds (UI custom 1–1440 minutes), default 15 minutes.
- LLM supports OpenAI-compatible non-streaming Chat Completions only; no streaming, Responses API, or custom vendor protocols. Non-loopback Base URL must be HTTPS. Request content (redacted) is sent to the configured service.
- Terminal AI conversations are not persisted and are lost on tab close.
- Group names 1–40 chars, case-insensitively unique; no nested groups or drag sorting.
- Activity status is based on Keybox-recorded manual connections within a fixed 30-day window.
