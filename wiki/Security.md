**English** | [简体中文](Security-zh-CN)

# Security

Full details: `docs/security.md`, `docs/ssh.md`, `docs/mcp.md`, `docs/kubernetes.md`, `docs/limitations.md`.

## Security Boundary

- Keybox's core goal is to prevent LLMs / external agents from obtaining passwords, private keys, and kubeconfig credentials. Credentials enter only controlled in-memory connections; agents using MCP can only request explicitly allowlisted commands.
- Files exported to `~/.ssh`, `~/.kube`, or written to `~/.ssh/config` are ordinary files readable by same-user processes and AI agents — **they are not part of the vault's security boundary**. Keep keys in the vault and use the built-in terminal or MCP allowlists to limit agent access.
- The vault master password cannot be recovered. Single-machine, single-user only; no cloud sync.

## Agent Threat Model and Isolation

Keybox exists to govern what untrusted or compromised agents can access and do: credentials stay in the encrypted vault, agents only request explicitly approved commands, and execution happens inside controlled process memory. The main risk categories are prompt injection / privilege abuse, credential and token exposure, lateral movement / destructive mistakes, and audit gaps. See [Built to Govern Agent Permissions](Agent-Isolation) for the diagrams, risk table, four isolation layers, and threat model.

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/agent-isolation.svg" alt="Agent risk and Keybox isolation boundary" width="100%">
</p>

## Data Locations

| Platform | Default data directory |
| --- | --- |
| macOS | `~/Library/Application Support/Keybox` |
| Linux | `$XDG_DATA_HOME/keybox` or `~/.local/share/keybox` |
| Windows | `%APPDATA%\Keybox` |

Directory `0700`, database `keybox.db` `0600`, WAL enabled, `PRAGMA secure_delete = ON`.

## Encryption

- Master password → scrypt (`N=131072, r=8, p=1`, 16-byte salt) → 32-byte key; minimum 12 characters, weak patterns rejected.
- Legacy PBKDF2-HMAC-SHA256 vaults upgrade automatically on successful unlock; on failure falls back without blocking recovery.
- Field-level AES-256-GCM (`v1:<nonce>:<ct+tag>`) for keys, passphrases, host/sudo passwords, password vault, kubeconfigs, audit logs, request logs, LLM config, MCP grants/rules. Deterministic ciphertext (`v1d:`) for equality-query columns; random nonces elsewhere.
- Master password change re-encrypts all ciphertext in a transaction.
- Structural columns (IDs, timestamps, ports, counts, status enums, file hashes) stay plaintext; SQLite encryption is application-layer field-level encryption, not SQLCipher.

## Two-Level Locking

- **Lock Vault** (`POST /api/vault/lock`): erases master key, closes SSH/Pod sessions and tunnels, revokes MCP grants and persisted rules.
- **Lock UI** (`POST /api/ui/lock`): hides main UI only; vault stays unlocked, authorized MCP calls continue; allow security policies and requester-fingerprint auto-approval rules continue to auto-approve new requests, while requests needing manual approval become pending without a dialog; management APIs return 423 `ui_locked`.
- Idle auto-lock (`auto_lock_seconds`, default 900; 0 disables).
- Touch ID unlock on macOS for both UI and vault (wrapping key stored in login keychain; 32-byte wrapper ciphertext stored in DB meta).

## Files and Interfaces

- Private key `0600`, public key `0644`, new `~/.ssh` `0700`; `O_NOFOLLOW` writes; refuse symlinks / non-regular targets even with `overwrite=true`.
- Modified deployment files are kept with warnings; forced removal deletes only regular files.
- HTTP binds `127.0.0.1` only; `/api/*` checks `X-Keybox-Token` and `Host`; strict CSP (`default-src 'self'`).
- Activity log, request audit log, and errors never contain keys, passphrases, passwords, tokens, raw requester fingerprints, or kubeconfig contents; payloads are recursively redacted and credential patterns replaced with `[REDACTED]`.
- MCP endpoint rejects browser `Origin` / `Sec-Fetch-Site`, requires JSON content type, and enforces command allowlists on every tool call; MCP SCP tools require exact absolute paths, reject local symlink / directory targets, and never return credentials or file contents in audit logs.

## Reporting Vulnerabilities

Do not open public issues. Follow `SECURITY.md` and use GitHub private vulnerability reporting.
