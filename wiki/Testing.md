**English** | [简体中文](Testing-zh-CN)

# Testing

Full test coverage notes and the UI verification checklist live in `docs/testing.md`.

## Running Tests

```bash
# C++ core tests (4286 checks)
ctest --test-dir build --output-on-failure
# or: ./build/keybox_tests

# HTTP API end-to-end tests (1730 checks, starts a real process)
node tests/e2e_api.mjs

# Run both suites
./scripts/test.sh
```

## What Is Covered

### C++ Core Tests

- **Vault and cryptography** — AES-256-GCM, scrypt / legacy PBKDF2 upgrade, field-level SQLite encryption, master-password re-encryption, passphrase generation and secure erase.
- **Keys** — generation, parsing, passphrase change / verification / clearing, rotation and revocation, temporary-key expiry cleanup, export permissions and modified-file protection, bidirectional `ssh-keygen` interoperability.
- **Hosts and configuration** — `~/.ssh/config` (including `Include`) and `known_hosts` parsing, host import, groups, activity status, probe persistence, system proxy rules, jump-host chains up to 8 levels with cycle rejection, sudo password behavior.
- **Built-in SSH stack** — real temporary `sshd` tests for in-memory key auth, PTY and SSE streaming, TOFU and host-key mismatch, SFTP, SCP batch transfers, jump chains, public-key deployment, port forwarding, and MCP creator-only deletion checks.
- **Kubernetes** — kubeconfig summary and structured YAML / JSON round-trip editing, reference validation, cluster jump tunnels, Pods parsing, built-in Pod terminal sessions, temporary kubeconfig `0600` cleanup.
- **MCP** — command allowlist validation and normalization, approval / expiry / revocation, token auth, exact `ssh_exec` and `kubectl` matching, single-file SCP upload/download exact path matching, symlink rejection and jump-chain transfer, risk hints, requester fingerprint auto-approval rules, cross-restart persistence without raw secrets.
- **Audit and redaction** — activity and request logs exclude secrets, raw fingerprints, tokens, kubeconfig contents, and passwords.

### HTTP API End-to-End Tests

The end-to-end suite launches a real Keybox process and a real `sshd`, then verifies token / Host / CSP enforcement, vault and key flows, host management, proxy transport, built-in SSH sessions and transfers, MCP fixed-port isolation and authorization, Kubernetes and Pods, UI locking, AI configuration, request audit redaction, and system ssh takeover.

### UI Verification

UI flows were validated end-to-end with headless Chrome during development, including onboarding, key lifecycle, hosts and jump chains, built-in SSH / transfers, MCP approval dialogs and risk panels, Kubernetes editor and Pod terminals, auto-lock and Touch ID states. See the [UI Overview](UI-Overview) page for screenshots and `docs/testing.md` for the full checklist.

## Continuous Integration

- `.github/workflows/ci.yml` builds the frontend and backend, runs C++ core tests and HTTP API end-to-end tests on macOS, and runs build checks on Linux and Windows.
- `.github/workflows/release.yml` builds release artifacts on version tags.

## Contributing Tests

- Put core logic in `src/core` with coverage in `tests/test_core.cpp`.
- Add end-to-end HTTP / MCP coverage in `tests/e2e_api.mjs` when behavior touches APIs, process boundaries, or real SSH / kubectl flows.
- Never commit real keys, passwords, tokens, local databases, or logs; use synthetic or temporary test fixtures.

## Related Pages

- [Development and Testing](Development-and-Testing)
- [Architecture](Architecture)
- [HTTP API](API)
- [UI Overview](UI-Overview)
