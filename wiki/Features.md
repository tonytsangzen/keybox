**English** | [简体中文](Features-zh-CN)

# Features

For full behavior and constraints see `docs/features.md`.

## Vault and Keys

- Master password stretched with scrypt (legacy PBKDF2 auto-upgraded); AES-256-GCM field-level encryption for private keys, passphrases, passwords, kubeconfigs, AI keys, audit logs, and MCP grants.
- Generate Ed25519 / RSA 3072 / RSA 4096 / ECDSA P-256 / P-384 / P-521; passphrase auto-generation, verification, change, reveal, clear.
- Temporary keys with expiry cleanup; rotation with host migration and deployment replacement; revocation with safe modified-file protection.
- Export keys to `~/.ssh` (`0600` / `0644`) and automatically update `~/.ssh/config` bindings.

## Hosts and Password Vault

- Multi-address hosts (up to 16 extra addresses) with per-address probing, groups, activity status, sorting, and filtering.
- ICMP Ping reachability; system proxy (SOCKS5 / HTTP CONNECT) with local-network bypass.
- Jump-host role and multi-level jump chains (max 8, cycle-safe), global jump host, MAC auto-detection with same-MAC merge prompt.
- Host sudo password storage for MCP sudo commands.
- Account password vault with groups, full-field encryption, and master-password re-authentication before revealing passwords.

## Built-in SSH Client

- Tabbed terminal using libssh2 + xterm.js, SSE streaming, multi-session, fullscreen mode with auto-hiding tab bar.
- Built-in known_hosts database with explicit trust dialog on unknown / mismatched host keys.
- SFTP browser, SCP batch upload/download for files and directories, drag-and-drop, local directory panel.
- Public-key deployment by login password over SFTP with deduplication, permission preservation, and atomic rename.
- Local port forwarding with persistent auto-recovery rules.

## Kubernetes

- `.kube` kubeconfig vault with scan, batch import, export, conflict confirmation.
- Structured kubeconfig editor (clusters, contexts, users, nested fields, sensitive masking, reference validation).
- Cluster-entry cards with jump-host SSH tunnels and TLS server-name preservation.
- Pod cards and built-in pod terminal (`kubectl exec -it` over local PTY + SSE).

## MCP and AI

- Standalone fixed-port Streamable HTTP MCP endpoint with explicit command allowlists (SSH commands, single-file SCP upload/download, kubectl, port forwarding, password retrieval), duration limits, and in-app approval dialogs.
- Heuristic risk hints and optional AI security pre-review; requester fingerprint + proof-key auto-approval rules with command and device scopes.
- Mainstream agent config injection (Claude Code, Qoder, Cursor, VS Code, Copilot CLI, Windsurf, Gemini CLI, Codex CLI).
- OpenAI-compatible LLM config and terminal AI assistant with `execute_command` tool calls and security gates.
- Activity log and recursively redacted request audit log.

## UI

- Master password, Touch ID vault unlock, idle UI auto-lock, two-level lock model.
- macOS menu-bar residency with pending-request bell badge and Dock attention bounce.
- Persisted filter / group selections per page.

See [Security](Security), [SSH and Terminal](SSH-and-Terminal), [Kubernetes](Kubernetes), [MCP](MCP), and [Limitations](Limitations) for details.
