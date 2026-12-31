**English** | [简体中文](README.zh-CN.md)

# Keybox · SSH Key Manager

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C.svg)](docs/architecture.md)
[![React 19](https://img.shields.io/badge/React-19-61DAFB.svg)](web/package.json)

Keybox is a local-first desktop SSH key and credential manager: the core is built with **C++17 + SQLite + OpenSSL**, the UI with **React + TypeScript**, and it is hosted in a native **WebView** (macOS WKWebView / Windows WebView2 / Linux WebKitGTK).

All private keys, key passphrases, host login passwords, vault passwords, and kubeconfigs are stored in a local encrypted vault, with fields encrypted using **AES-256-GCM** under a key derived from the master password. Keybox's core goal is to **prevent LLMs / external agents from obtaining passwords and keys themselves**: credentials only enter controlled connections inside process memory, and agents using MCP can only request explicitly listed commands without ever touching keys or passwords. When sharing with the system `ssh`, keys can be exported on demand in standard OpenSSH format (using `bcrypt_pbkdf + aes256-ctr` when passphrase-protected); exported files are ordinary compatibility files and are **not part of the vault's security boundary**.

In addition to management features, Keybox includes a tabbed SSH client built on **libssh2 + xterm.js** that uses vault credentials to open terminals, browse remote files, and transfer files in batch via SCP, with multi-level jumps, port forwarding, Kubernetes pod terminals, and system `ssh` command takeover.

## Core Features

- **Encrypted vault** — scrypt-derived key from the master password; field-level encryption for private keys, passphrases, passwords, kubeconfigs, and audit logs; full re-encryption on master password change and Touch ID unlock.
- **Key lifecycle** — generate, import, manage passphrases, temporary keys, expiry cleanup, rotation, revocation, and `~/.ssh` export (with automatic `~/.ssh/config` updates).
- **Remote hosts and credentials** — multi-address probing, groups, activity status, jump-host chains, MAC auto-detection and same-MAC merge, sudo password, system proxy and local-network direct rules.
- **Built-in SSH client** — multi-tab terminal, SFTP / SCP transfer with drag-and-drop, host-key confirmation dialogs, public-key deployment by password, local port forwarding (persistent auto-recovery).
- **Kubernetes clusters and Pods** — `.kube` kubeconfig structured editing and vault encryption, cluster-entry jump tunnels, pod cards, and built-in pod terminals.
- **Controlled MCP access** — standalone fixed-port Streamable HTTP MCP endpoint; agents must obtain authorization against a command allowlist (SSH commands, single-file SCP upload/download, kubectl, port forwarding, password retrieval), with risk hints, AI security pre-review, requester fingerprint auto-approval rules, and cross-restart persistence.
- **System `ssh` takeover** — lets system `ssh` use vault credentials on demand via a local agent socket and askpass helper, with three-layer security policies and per-terminal-session approval.
- **AI assistant** — OpenAI-compatible LLM configuration, security pre-review, and terminal AI assistant (`execute_command` tool calls that run automatically on approval or wait for manual confirmation).
- **UI locking** — idle auto-lock, master password / Touch ID unlock, with already-authorized MCP calls continuing to run while locked.
- **Password vault** — grouped account/password storage, re-authentication before revealing a password, and full-field encryption.

See [Features](docs/features.md) for the complete behavior and constraints of every module.

## Quick Start

Requirements: C++17 compiler, CMake ≥ 3.20, OpenSSL ≥ 3, SQLite 3, libssh2 ≥ 1.11, Node.js ≥ 20 (on macOS: `brew install cmake ninja openssl sqlite libssh2 node`).

```bash
./scripts/build.sh          # build web UI → embed assets → build backend → run C++ tests
./build/keybox            # open the native desktop window
./build/keybox --no-gui   # local server only; open the printed URL in a browser
```

On macOS you can build an app bundle:

```bash
./scripts/package_macos.sh
ditto build/Keybox.app /Applications/Keybox.app
open /Applications/Keybox.app
```

See [Development](docs/development.md) for full build steps, CLI options, environment variables, cross-platform notes, and packaging.

## Documentation

| Document | Contents |
| --- | --- |
| [Features](docs/features.md) | Complete feature behavior and constraints for every module |
| [Architecture](docs/architecture.md) | Process architecture, module layout, and directory structure |
| [Development](docs/development.md) | Dependencies, build, CLI options, environment variables, macOS packaging, frontend dev |
| [Security](docs/security.md) | Data locations, vault and field-level encryption, OpenSSH format, locking, interface hardening, security boundary |
| [SSH Client & Connections](docs/ssh.md) | `~/.ssh` import, built-in SSH client, system ssh takeover, MAC merge |
| [Kubernetes & kubeconfig](docs/kubernetes.md) | kubeconfig vault, cluster jump tunnels, Pods, pod terminal |
| [MCP Interface](docs/mcp.md) | MCP endpoint, command allowlist, approval dialogs, auto-approval rules, risk hints |
| [HTTP API Summary](docs/api.md) | UI / MCP HTTP endpoints and error codes |
| [Testing](docs/testing.md) | Test commands and coverage for C++ / end-to-end / UI flows |
| [Known Limitations](docs/limitations.md) | Platform, protocol, security boundary, and capability limits |
| [Third-Party Components](docs/third-party.md) | Dependencies and license notes |
| [Chinese Documentation](docs/zh-CN/README.md) | 简体中文文档 |

Wiki-ready pages (English and Chinese) are available in [`wiki/`](wiki/Home.md).

## Contributing

Issues and pull requests are welcome. Please read the [Contributing Guide](CONTRIBUTING.md) and [Code of Conduct](CODE_OF_CONDUCT.md) first. For security issues, report privately according to the [Security Policy](SECURITY.md) instead of opening a public issue.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Keybox Contributors. See [Third-Party Components](docs/third-party.md) for dependency licenses.
