**English** | [简体中文](Home-zh-CN)

# Keybox Wiki

Keybox is a local-first desktop SSH key and credential manager built with **C++17 + SQLite + OpenSSL** and a **React + TypeScript** UI hosted in a native WebView (macOS WKWebView / Windows WebView2 / Linux WebKitGTK).

Its core goal is to **prevent LLMs and external agents from obtaining passwords and keys themselves**: credentials stay in an encrypted vault and only enter controlled in-memory connections, while agents use MCP to request explicitly approved commands without ever touching keys or passwords.

## Wiki Pages

| Page | Summary |
| --- | --- |
| [Getting Started](Getting-Started) | Dependencies, build, run options, macOS app packaging, first run |
| [Features](Features) | Vault, keys, hosts, SSH client, password vault, Kubernetes, MCP, AI assistant |
| [Security](Security) | Encryption, data locations, locking, biometrics, security boundary |
| [SSH and Terminal](SSH-and-Terminal) | `~/.ssh` import, built-in SSH client, jump hosts, port forwarding, system ssh takeover |
| [Kubernetes](Kubernetes) | kubeconfig vault, cluster entries, Pods, built-in pod terminal |
| [MCP](MCP) | Fixed-port endpoint, command allowlist, approvals, risk hints, auto-approval |
| [Development and Testing](Development-and-Testing) | Modules, build, C++ and end-to-end tests, contributing |
| [Limitations](Limitations) | Platform limits, protocol support, known boundaries |

Chinese pages are available with the `-zh-CN` suffix (see [首页](Home-zh-CN)).

## Quick Build

```bash
./scripts/build.sh          # build UI, embed assets, compile backend, run C++ tests
./build/keybox            # desktop window
./build/keybox --no-gui   # local server only
```

Requirements: C++17 compiler, CMake ≥ 3.20, OpenSSL ≥ 3, SQLite 3, libssh2 ≥ 1.11, Node.js ≥ 20.

## Detailed Documentation

The repository contains complete reference documentation:

- English: `docs/` (features, architecture, development, security, ssh, kubernetes, mcp, api, testing, limitations, third-party)
- Simplified Chinese: `docs/zh-CN/`

## Contributing and Security

- Read `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md` before contributing.
- Report security issues privately according to `SECURITY.md`; do not open public issues for vulnerabilities.
