**English** | [简体中文](zh-CN/architecture.md)

# Architecture and Directory Structure

```
┌────────────────────────────── Keybox executable ──────────────────────────────┐
│                                                                                │
│  WebView window (webview.h)                                                    │
│    macOS: WKWebView · Windows: WebView2 · Linux: WebKitGTK                     │
│         │  http://127.0.0.1:<random port>/?token=<random token>                │
│         ▼                                                                      │
│  Local UI/API HTTP server (cpp-httplib, binds 127.0.0.1 only)                  │
│    ├── Embedded React static assets (baked into the binary at build time)      │
│    └── /api/*  (validates X-Keybox-Token and Host, CSP blocks external)      │
│                                                                                │
│  Agent ──▶ http://127.0.0.1:<fixed MCP port, default 17321>/mcp, /mcp/auth/*   │
│    └── Standalone MCP HTTP listener (cpp-httplib, 127.0.0.1 only, Host check)  │
│         ▼                                                                      │
│  Service layer (src/core/service.*) + McpManager (src/core/mcp.*)              │
│    ├── Vault: scrypt master key (legacy PBKDF2 auto-upgrade) + AES-256-GCM     │
│    │           field-level encryption                                          │
│    ├── sshkey: OpenSSH key generation / parsing / passphrase handling / PEM    │
│    ├── Lifecycle: expiry cleanup thread + query-time validation                │
│    ├── ssh_client: libssh2 session / PTY / jump tunnels / SFTP / SCP /         │
│    │               public-key deploy / port forwarding / remote exec           │
│    ├── mcp: authorization requests and grants (memory) / JSON-RPC / tool       │
│    │        dispatch / controlled kubectl                                      │
│    └── File ops: O_NOFOLLOW writes, permissions, hash-checked cleanup          │
│         ▼                                                                      │
│  SQLite (WAL, 0600)   ~/.ssh exports   audit log                               │
│                                                                                │
└────────────────────────────────────────────────────────────────────────────────┘
```

- The WebView only loads the UI from a local loopback address. UI and core communicate through a token-protected JSON API, so you can also start with `--no-gui` and access it from a browser.
- Built-in SSH terminal output is pushed from C++ to the frontend over SSE (chunked `text/event-stream` with base64-encoded bytes per event); input and resize events are sent back via token-protected POST requests. Terminal rendering uses `@xterm/xterm` + `@xterm/addon-fit` + `@xterm/addon-web-links`; the SSH / SFTP / SCP stack is implemented entirely by system `libssh2`.
- The same API serves both the desktop window and automated tests or scripted operations.
- The MCP interface runs on a **standalone fixed-port listener** (default `127.0.0.1:17321`, configurable via `--mcp-port` or `KEYBOX_MCP_PORT`), separate from the UI/API random port (`--port`): the UI `/api/*` accepts only requests carrying the UI token and validates Host; the MCP listener exposes only `/mcp` and `/mcp/auth/*`. `/mcp` uses separate ephemeral agent tokens issued through in-app dialog approval, tied to an explicit command list and authorization duration; `/mcp/auth/request` and `/mcp/auth/status` exist only for loopback authorization bootstrapping. MCP POST endpoints reject requests with browser `Origin` / `Sec-Fetch-Site` headers and require `Content-Type: application/json`. MCP grants and auto-approval rules persist in local SQLite for reuse across restarts (raw tokens are stored encrypted with the vault key and authenticated via irreversible hashes; auto-approval rules store only irreversible fingerprint digests and client proof-key digests). Pending requests live in memory only.

## Directory Structure

```
keybox/
├── CMakeLists.txt
├── LICENSE / README.md / README.zh-CN.md / CHANGELOG.md
├── CONTRIBUTING.md / CODE_OF_CONDUCT.md / SECURITY.md (+ .zh-CN.md mirrors)
├── .github/
│   ├── workflows/ci.yml      # macOS build + tests / Linux and Windows build checks
│   ├── ISSUE_TEMPLATE/       # Issue templates
│   └── PULL_REQUEST_TEMPLATE.md
├── docs/                     # English docs: architecture, development, security, SSH, Kubernetes, MCP, API, testing, limitations, third-party
│   └── zh-CN/                # Simplified Chinese mirrors
├── wiki/                     # GitHub Wiki-ready pages (English + -zh-CN pages, sidebar/footer)
├── scripts/
│   ├── build.sh              # build web UI → embed assets → compile backend → run C++ tests
│   ├── test.sh               # run C++ core tests and HTTP API end-to-end tests
│   ├── embed_assets.mjs      # generate C++ byte arrays from web/dist
│   └── package_macos.sh      # build and sign build/Keybox.app
├── src/
│   ├── core/                 # core library (no HTTP / UI dependency)
│   │   ├── crypto.*          # AES-256-GCM, scrypt / PBKDF2, random, passphrase generation, secure erase
│   │   ├── bcrypt_pbkdf.*    # OpenSSH-compatible bcrypt_pbkdf (OpenBSD Blowfish tables)
│   │   ├── sshkey.*          # OpenSSH key generation, parsing, passphrase re-encryption, PEM import
│   │   ├── sshconfig.*       # ~/.ssh/config (with Include) and known_hosts parsing
│   │   ├── ssh_takeover.*    # system ssh takeover: agent socket, ssh wrapper script, askpass helper
│   │   ├── terminal.*        # SSH command building, shell escaping, cross-platform terminal launcher scripts
│   │   ├── ssh_client.*      # built-in SSH client: libssh2 session, PTY, multi-level jump tunnels, SFTP, SCP, deploy, port forwarding, known_hosts
│   │   ├── database.*        # SQLite wrapper and schema
│   │   ├── fsutil.*          # safe file I/O (no symlink following), permissions, hashing
│   │   ├── kubeconfig.*      # kubeconfig YAML/JSON summary parsing and structured editing
│   │   ├── kube_ops.*        # cluster-entry kubectl execution, pod listing/parsing, pod terminal launch
│   │   ├── pod_terminal.*    # built-in pod terminal session: local PTY forkpty + kubectl exec + SSE stream/input/resize
│   │   ├── platform_auth.*   # platform biometrics: macOS LocalAuthentication / LocalAuthenticationEmbeddedUI (unavailable stub elsewhere)
│   │   ├── app_attention.*   # native app attention for pending MCP authorizations (macOS)
│   │   ├── proc.*            # child process execution (argv, timeout kill, output truncation)
│   │   ├── mcp.*             # MCP Streamable HTTP endpoint, dialog approval requests / token management, tool dispatch, internal kubectl
│   │   ├── ai.*              # OpenAI-compatible LLM config, security pre-review, terminal AI assistant
│   │   ├── agent_config.*    # mainstream agent MCP config detection and injection
│   │   ├── netprobe.*        # ICMP ping / proxy TCP probing and local subnet detection
│   │   ├── proxy.*           # system proxy detection, SOCKS5 / HTTP CONNECT transport
│   │   ├── redact.*          # request log and command text redaction
│   │   ├── error.h           # unified error types and codes
│   │   └── service.*         # vault, key lifecycle, hosts, password vault, import/export, audit
│   ├── server/
│   │   ├── api.*             # HTTP routes, token checks, static asset serving
│   │   └── embedded_assets.h # embedded asset interface
│   └── app/
│       ├── main.cpp          # startup, argument parsing, signals, lifecycle
│       ├── gui.*             # WebView desktop window and macOS menu bar
│       └── app_icon_data.h   # embedded 1024px app icon
├── web/                      # React 19 + TypeScript + Vite
│   ├── src/pages/            # vault lock, UI lock, dashboard, keys, hosts, password vault, Kubernetes (clusters + Pods), port forwarding, SSH terminal, MCP, audit log, settings
│   ├── src/components/       # drawers, dialogs, base components, host/key import dialogs, file transfer panel, deploy key dialog, MCP approval dialog, kubeconfig editor, security policy editor
│   ├── src/lib/              # time/status formatting, frontend passphrase generation, SSH file/drag-drop helpers, persisted state & biometric hooks
│   └── src/styles.css        # design system (warm paper background + ink sidebar + brass accent)
├── tests/
│   ├── test_core.cpp         # C++ unit/integration tests (real ssh-keygen / sshd interoperability)
│   └── e2e_api.mjs           # HTTP API end-to-end tests against a real process (real sshd sessions/transfers)
└── third_party/              # nlohmann/json, cpp-httplib, webview, licenses
```
