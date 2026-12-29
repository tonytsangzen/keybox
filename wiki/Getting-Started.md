**English** | [简体中文](Getting-Started-zh-CN)

# Getting Started

## Requirements

- C++17 compiler (Xcode Command Line Tools on macOS), CMake ≥ 3.20, Ninja (optional)
- OpenSSL ≥ 3, SQLite 3, pthreads, libssh2 ≥ 1.11
- Node.js ≥ 20 and npm (build the frontend)
- macOS needs no extra WebView packages; `ssh-keygen` and `sshd` are used by tests only

```bash
# macOS example
brew install cmake ninja openssl sqlite libssh2 node
```

Linux: `libwebkit2gtk-4.1-dev libgtk-3-dev libssl-dev libsqlite3-dev libssh2-1-dev pkg-config`.
Windows: MSVC + CMake, WebView2 SDK auto-fetched via NuGet, provide libssh2 (e.g. vcpkg).

## Build

```bash
./scripts/build.sh
```

This builds the React UI (`web/`), embeds it into the C++ binary, compiles, and runs the C++ tests. Output: `build/keybox`.

Manual steps:

```bash
cd web && npm ci && npm run build && cd ..
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

## Run

```bash
./build/keybox                 # native desktop window (1280×840 default)
./build/keybox --no-gui        # local server only; open the printed URL
./build/keybox --help
./build/keybox --version
```

| Option | Purpose |
| --- | --- |
| `--port <N>` | UI / API port (default `0` auto-free; `127.0.0.1` only) |
| `--mcp-port <N>` | Fixed MCP port (default `17321`; `0` auto; env `KEYBOX_MCP_PORT`) |
| `--no-gui` | Headless server only |
| `--data-dir <PATH>` | Data directory |
| `--ssh-dir <PATH>` | SSH directory (default `~/.ssh`) |
| `--kube-dir <PATH>` | `.kube` directory (default `~/.kube`) |
| `--web-dir <PATH>` | Load UI assets from disk (dev) |
| `--kdf-iterations <N>` | Legacy PBKDF2 iterations (tests only; default `600000`) |
| `--probe-interval <N>` | Host probe interval seconds (default `300`, `0` disables) |

Startup prints `KEYBOX_URL=http://127.0.0.1:<port>/?token=<token>` and `KEYBOX_MCP_URL=http://127.0.0.1:17321/mcp`.

Environment variables: `KEYBOX_MCP_PORT`, `KEYBOX_SYSTEM_PROXY=0`, `KEYBOX_PROXY_URL`, `KEYBOX_KUBECTL`, `KEYBOX_NO_GUI`, `KEYBOX_TERMINAL` / `KEYBOX_TERMINAL_APP`, `KEYBOX_SIGN_DIR`, `KEYBOX_BIN`.

## macOS App Bundle

```bash
./scripts/package_macos.sh
ditto build/Keybox.app /Applications/Keybox.app
open /Applications/Keybox.app
```

Bundle ID `com.keybox.app`, minimum macOS 11. Data remains in `~/Library/Application Support/Keybox`.

## First Use

1. Create a master password (at least 12 characters; cannot be recovered if lost).
2. Import keys/hosts from `~/.ssh` or add them manually; connect via built-in SSH terminal.
3. Optional: import kubeconfigs from `.kube` on the Kubernetes page.
4. Optional: configure an LLM for security pre-review and terminal AI assistant in Settings.
5. Connect agents through the MCP endpoint `http://127.0.0.1:17321/mcp`; authorize each explicit command list in the approval dialog.

## Frontend Development

```bash
./build/keybox --no-gui --port 8787
cd web && VITE_API_TARGET=http://127.0.0.1:8787 npm run dev
```

Open `http://localhost:5173/` using the full URL with `?token=` from backend logs. After editing `web/src`, run `npm run build` before rebuilding the backend so embedded assets refresh.

## Next

- [Security](Security) · [SSH and Terminal](SSH-and-Terminal) · [MCP](MCP) · [Features](Features)
