**English** | [简体中文](CHANGELOG.zh-CN.md)

# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **MCP SCP file transfer**: added controlled `scp_upload` / `scp_download` MCP tools for single regular files with exact host and absolute path allowlists, jump-chain support, symlink/directory protection, high-risk hints, and `mcp.scp_upload` / `mcp.scp_download` audit events.

## [1.0.0] - 2026-12-30

First public release.

### Added

- **Vault and encryption**: scrypt master-password derivation, AES-256-GCM field-level encryption, automatic upgrade of legacy PBKDF2 vaults, full re-encryption on master password change, Touch ID unlock, and UI idle auto-lock.
- **Key management**: Ed25519 / RSA / ECDSA key generation, passphrase management, temporary-key expiry cleanup, rotation and revocation, `~/.ssh` scan import, and export with automatic `~/.ssh/config` updates.
- **Remote hosts**: multi-address registration and probing, groups, filtering and sorting, activity status, jump-host roles and multi-level jump chains, system proxy and local-network direct rules, MAC auto-detection and same-MAC merge, and saved sudo passwords.
- **Built-in SSH client**: libssh2 + xterm.js multi-tab terminal, known_hosts confirmation dialogs, SFTP / SCP file transfer with drag-and-drop, public-key deployment by password, and persistent local port forwarding.
- **Kubernetes**: `.kube` kubeconfig encrypted vault, structured editing, cluster-entry jump tunnels, pod cards, and built-in pod terminals.
- **Controlled MCP access**: standalone fixed-port Streamable HTTP endpoint, command allowlist authorization, in-app approval dialogs, risk hints, AI security pre-review, requester fingerprint auto-approval rules, mainstream agent config injection, and cross-restart authorization persistence.
- **System ssh takeover**: local agent socket signing, PATH wrapper script and askpass password authentication, three-layer security policies, and per-terminal-session approval.
- **AI assistant**: OpenAI-compatible LLM configuration, security pre-review, and terminal AI assistant tool calls.
- **Password vault**: group management, field-level encryption, and re-authentication before revealing passwords.
- **Observability**: activity log and recursively redacted request audit log.
- **Delivery**: macOS `.app` packaging script, C++ core tests, and HTTP API end-to-end tests.

### Documentation

- Open-source documentation structure: bilingual `docs/` pages (English and `docs/zh-CN/`), wiki-ready pages in `wiki/`, root community files, and project metadata.
