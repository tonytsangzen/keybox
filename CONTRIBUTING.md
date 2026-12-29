**English** | [简体中文](CONTRIBUTING.zh-CN.md)

# Contributing Guide

Thank you for your interest in contributing to Keybox. This guide describes the local development, testing, and pull request workflow.

## Development Environment

For dependencies and build steps see [Development](docs/development.md). Recommended first step:

```bash
brew install cmake ninja openssl sqlite libssh2 node   # macOS example
./scripts/build.sh
```

`scripts/build.sh` builds the web UI, embeds static assets, compiles the C++ backend, and runs the C++ tests.

For standalone frontend development, start the headless backend and let Vite proxy `/api`:

```bash
./build/keybox --no-gui --port 8787
cd web && VITE_API_TARGET=http://127.0.0.1:8787 npm run dev
```

After changing `web/src`, rebuild the frontend (`cd web && npm run build`) before rebuilding the backend so the embedded assets inside the binary are updated.

## Running Tests

```bash
./scripts/test.sh
```

This script runs the C++ core tests (`ctest`) and the HTTP API end-to-end tests (`node tests/e2e_api.mjs`). See [Testing](docs/testing.md) for coverage details. The end-to-end suite starts a real `sshd` and local processes inside temporary directories without touching your real `~/.ssh` or `~/.kube`.

## Code Conventions

- **Layering**: `src/core` holds core logic and does not depend on HTTP or UI; `src/server/api.*` handles routing and validation; `src/app` handles startup and the WebView shell. Prefer putting new features in `src/core` and adding unit tests.
- **Frontend**: React 19 + TypeScript + Vite. Components live in `web/src/components` and `web/src/pages`; design tokens and base styles live in `web/src/styles.css`.
- **Security-sensitive changes**: For changes touching the vault, credentials, MCP authorization, the SSH client, file writes, or path handling, update the relevant security model documentation and add tests for rejection paths, privilege boundaries, and locked states.
- **Logs and audit**: Never write private keys, passphrases, passwords, tokens, raw requester fingerprints, or kubeconfig contents into activity logs, request audit logs, or error messages.
- **Style**: Follow surrounding file style: 4 spaces for C++, 2 spaces for frontend and scripts (see `.editorconfig`). Run tests before submitting and keep `git diff` free of unrelated changes.

## Documentation

Documentation lives in `docs/` (English) and `docs/zh-CN/` (Simplified Chinese); the index is [docs/README.md](docs/README.md). When behavior, APIs, CLI options, environment variables, or security constraints change, update the corresponding documents in both languages. Record user-visible changes under `Unreleased` in [CHANGELOG.md](CHANGELOG.md).

Wiki-ready pages live in `wiki/` (English pages plus `-zh-CN` counterparts). Keep them in sync with major user-facing changes; publishing instructions are in `wiki/README.md`.

## Submitting Pull Requests

1. Create a topic branch from `main`.
2. Keep commits focused and explain the purpose of the change (Conventional Commits style is recommended, e.g. `fix(mcp): ...`, `docs: ...`).
3. Fill out the pull request template with changes, testing, and compatibility impact.
4. Confirm all tests pass, docs are updated, and no local data or secrets are committed.

By submitting a contribution you agree to license it under the terms of the [MIT License](LICENSE).

## Reporting Issues

- Bugs and feature requests: use the issue templates.
- Security issues: do not open a public issue; report privately according to the [Security Policy](SECURITY.md).
- Community participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
