**English** | [简体中文](Architecture-zh-CN)

# Architecture and Directory Structure

Keybox ships as a single C++17 executable with an embedded React UI and two loopback HTTP listeners: a token-protected UI/API server on a random port and a standalone MCP endpoint on a fixed port. Full reference: `docs/architecture.md`.

```mermaid
flowchart TB
  subgraph App["Keybox executable (single C++17 process)"]
    UI["Native WebView<br/>React 19 + TypeScript UI"]
    API["Local UI / API server<br/>127.0.0.1 random port<br/>X-Keybox-Token and Host checks"]
    MCP["Standalone MCP listener<br/>127.0.0.1:17321<br/>/mcp and /mcp/auth/*"]
    SVC["Service layer<br/>vault, keys, hosts, passwords, kubeconfigs, audit"]
    MGR["McpManager<br/>allowlist, approvals, tokens"]
    CORE["Core modules<br/>crypto, sshkey, ssh_client, proxy, kube_ops, pod_terminal"]
    DB[("SQLite WAL, 0600<br/>field-level AES-256-GCM")]
    EXP["~/.ssh and ~/.kube exports<br/>ordinary files"]
  end
  UI --> API --> SVC
  Agent["External agent"] --> MCP --> MGR --> SVC
  SVC --> CORE
  SVC --> DB
  CORE --> EXP
```

## Runtime Boundaries

- **Desktop shell and UI** — The WebView only loads the UI from a loopback URL with a random token. React assets are embedded into the binary at build time and served by the local UI/API server. With `--no-gui`, the same server can be opened in a browser.
- **UI/API server** — Listens on `127.0.0.1` only, validates `X-Keybox-Token`, rejects non-loopback `Host` headers, and serves `/api/*`. The same API serves the desktop window, automated tests, and scripted operations.
- **Standalone MCP listener** — Runs on a separate fixed port (default `17321`, configurable with `--mcp-port` or `KEYBOX_MCP_PORT`) and exposes only `/mcp` and `/mcp/auth/*`. It uses its own approval-issued agent tokens, rejects browser `Origin` / `Sec-Fetch-Site` headers and non-JSON POSTs, and never serves UI assets or `/api/*`.
- **Service layer and core modules** — `src/core` has no HTTP or UI dependency and contains vault encryption, key lifecycle, host and password management, libssh2 SSH / SFTP / SCP / jumps / port forwarding, system ssh takeover, Kubernetes and pod terminal execution, proxy and probe support, MCP authorization, AI review, agent config injection, and redaction.
- **Persistence** — SQLite runs in WAL mode with `0600` permissions; sensitive fields are encrypted with AES-256-GCM. Temporary kubeconfigs are written with `0600` under the data directory and removed after use. Files exported to `~/.ssh` or `~/.kube` are ordinary files outside the vault boundary.

## Terminal Streaming

Built-in SSH and Pod terminal output flows from C++ to the frontend over SSE (`text/event-stream`, base64 bytes per event). Terminal input and resize events return through token-protected POST requests. The UI renders terminal sessions with `@xterm/xterm`, `@xterm/addon-fit`, and `@xterm/addon-web-links`; the SSH / SFTP / SCP stack is implemented with system `libssh2`.

## Directory Layout

```text
keybox/
├── CMakeLists.txt
├── README.md / README.zh-CN.md / CHANGELOG.md
├── CONTRIBUTING.md / CODE_OF_CONDUCT.md / SECURITY.md (+ .zh-CN.md)
├── .github/workflows/          # CI and release workflows
├── docs/                       # English reference docs
│   └── zh-CN/                  # Simplified Chinese mirrors
├── wiki/                       # GitHub Wiki source pages and images
├── scripts/
│   ├── build.sh                # build UI, embed assets, compile, run C++ tests
│   ├── test.sh                 # C++ tests and HTTP API end-to-end tests
│   ├── embed_assets.mjs        # generate embedded C++ asset arrays
│   └── package_macos.sh        # build and sign build/Keybox.app
├── src/
│   ├── core/                   # core library without HTTP or UI dependencies
│   ├── server/                 # HTTP routes, token checks, static assets
│   └── app/                    # startup, WebView shell, macOS menu bar
├── web/                        # React 19 + TypeScript + Vite frontend
├── tests/
│   ├── test_core.cpp           # C++ unit and integration tests
│   └── e2e_api.mjs             # HTTP API end-to-end tests
└── third_party/                # nlohmann/json, cpp-httplib, webview, licenses
```

## Related Pages

- [Development and Testing](Development-and-Testing)
- [Security](Security)
- [HTTP API](API)
- [Third-Party Components](Third-Party)
- [Features](Features)
