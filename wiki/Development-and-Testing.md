**English** | [简体中文](Development-and-Testing-zh-CN)

# Development and Testing

Full details: `docs/development.md`, `docs/architecture.md`, `docs/testing.md`, `CONTRIBUTING.md`. Dedicated pages: [Architecture](Architecture), [Testing](Testing), [HTTP API](API).

## Architecture

- Single C++17 executable: WebView window → local UI/API HTTP server (embedded React assets, `/api/*` with `X-Keybox-Token` + Host checks) → Service layer (vault, key lifecycle, hosts, imports/exports, audit) + McpManager.
- Standalone MCP listener on a fixed port (default `17321`) exposing only `/mcp` and `/mcp/auth/*`.
- SQLite (WAL, `0600`), `~/.ssh` exports, audit logs.
- `src/core`: core logic with no HTTP/UI dependency. `src/server`: HTTP routes and static assets. `src/app`: startup, WebView shell, macOS menu bar. `web/`: React 19 + TypeScript + Vite. `tests/`: `test_core.cpp`, `e2e_api.mjs`. `third_party/`: nlohmann/json, cpp-httplib, webview.

## Build and Run

```bash
./scripts/build.sh
./build/keybox            # desktop window
./build/keybox --no-gui   # browser-only local server
```

Useful env vars: `KEYBOX_MCP_PORT`, `KEYBOX_SYSTEM_PROXY=0`, `KEYBOX_PROXY_URL`, `KEYBOX_KUBECTL`, `KEYBOX_NO_GUI`, `KEYBOX_TERMINAL` / `KEYBOX_TERMINAL_APP`, `KEYBOX_SIGN_DIR`.

Frontend dev:

```bash
./build/keybox --no-gui --port 8787
cd web && VITE_API_TARGET=http://127.0.0.1:8787 npm run dev
```

macOS bundle:

```bash
./scripts/package_macos.sh
ditto build/Keybox.app /Applications/Keybox.app
```

GitHub Actions CI builds and tests on macOS and runs build checks on Linux and Windows (`.github/workflows/ci.yml`).

## Tests

```bash
./scripts/test.sh
```

- C++ core tests: 4286 checks; covers encryption, key formats and `ssh-keygen` interop, host/config parsing, probes, jump chains, built-in SSH / SFTP / SCP / port forwarding, deploy key, `.kube` vault, MCP authorization, Kubernetes/pods, MCP sudo, fingerprint auto-approval, SQLite encryption, system ssh takeover.
- HTTP API end-to-end tests: 1730 checks; starts a real process and real `sshd`, covers vault, keys, hosts, proxy, built-in SSH, MCP fixed port and authorization, Kubernetes/Pods, risk hints, UI lock, AI config, request audit, ssh takeover.
- UI flows were verified with headless Chrome during development; see `docs/testing.md` for the full checklist.

## Contributing

- Read `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md`.
- Keep changes layered: core logic in `src/core` with unit tests; update both English and Chinese docs (`docs/`, `docs/zh-CN/`) and wiki pages when behavior changes.
- Never commit real keys, passwords, tokens, local databases, or logs.
- Report security issues privately per `SECURITY.md`.
