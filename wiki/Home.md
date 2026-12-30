**English** | [简体中文](Home-zh-CN)

# Keybox Wiki

Its core goal is to **prevent LLMs and external agents from obtaining passwords and keys themselves**: credentials stay in an encrypted vault and only enter controlled in-memory connections, while agents use MCP to request explicitly approved commands without ever touching keys or passwords.

## Built to Govern Agent Permissions

Keybox exists so that LLMs and external agents can **use** authorized SSH and Kubernetes capabilities without ever **holding** the credentials. Keys, passphrases, host passwords, and kubeconfigs stay in an encrypted local vault and only enter controlled in-memory connections; agents must request explicit, named commands and receive only execution output.

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/agent-isolation.svg" alt="Agent risk and Keybox isolation boundary" width="100%">
</p>

Keybox is a local-first desktop SSH key and credential manager built with **C++17 + SQLite + OpenSSL** and a **React + TypeScript** UI hosted in a native WebView (macOS WKWebView / Windows WebView2 / Linux WebKitGTK).

| Agent risk | How Keybox isolates it |
| --- | --- |
| Prompt injection & privilege abuse | Explicit command allowlist, exact matching, manual approval, `-32004` without execution |
| Credential & token exposure | Private keys, passwords, and kubeconfigs stay in the AES-256-GCM vault and are never returned to agents |
| Lateral movement & destructive mistakes | Device scope, sudo flag matching, risk hints, AI security pre-review |
| Audit black box | Redacted activity/request logs, explicit grants, tokens revoked on vault lock |

Read [Built to Govern Agent Permissions](Agent-Isolation) for the full agent risk model and the four isolation layers.

<blockquote>
<p><strong>Boundary note:</strong> Files exported to <code>~/.ssh</code>, <code>~/.kube</code>, or <code>~/.ssh/config</code> are ordinary files readable by same-user processes and agents — they are not part of the vault's isolation boundary.</p>
</blockquote>

## Interface at a Glance

Keybox runs as a native desktop app with a dark navigation rail and a light operational workspace. All screenshots use synthetic demo data.

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-dashboard.png" alt="Keybox workspace dashboard with vault overview, active keys, hosts, rotation reminders, and recent activity" width="100%">
</p>

**Workspace overview** — active keys, remote hosts, ephemeral-key countdowns, rotation reminders, and recent activity in one view.

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-mcp-dialog.png" alt="Keybox MCP client approval dialog showing requested commands, risk hints, and grant duration" width="100%">
</p>

**Controlled agent access** — each MCP authorization request shows the exact command list, risk hints, and grant duration before anything runs.

See [UI Overview](UI-Overview) for the complete visual tour: lock screen, keys, hosts, password vault, Kubernetes, built-in SSH terminal, port forwarding, MCP, and three-tier security policies.

## Wiki Pages

| Page | Summary |
| --- | --- |
| [Getting Started](Getting-Started) | Dependencies, build, run options, macOS app packaging, first run |
| [Features](Features) | Vault, keys, hosts, SSH client, password vault, Kubernetes, MCP, AI assistant |
| [UI Overview](UI-Overview) | Screenshot tour: lock screen, workspace, keys, hosts, password vault, Kubernetes, terminal, port forwarding, MCP, security policies |
| [Agent Isolation](Agent-Isolation) | Why Keybox exists for agent permission control: risks, threat model, four isolation layers |
| [Architecture](Architecture) | Single-process runtime boundaries, module responsibilities, terminal streaming, directory layout |
| [Security](Security) | Encryption, data locations, locking, biometrics, security boundary |
| [SSH and Terminal](SSH-and-Terminal) | `~/.ssh` import, built-in SSH client, jump hosts, port forwarding, system ssh takeover |
| [Kubernetes](Kubernetes) | kubeconfig vault, cluster entries, Pods, built-in pod terminal |
| [MCP](MCP) | Fixed-port endpoint, command allowlist, approvals, risk hints, auto-approval |
| [HTTP API](API) | Authentication, response envelopes, UI/MCP endpoint groups, error codes |
| [Development and Testing](Development-and-Testing) | Modules, build, C++ and end-to-end tests, contributing |
| [Testing](Testing) | Test commands, core and API coverage, CI, UI verification |
| [Third-Party Components](Third-Party) | Bundled dependencies, licenses, runtime system libraries |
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
