**English** | [简体中文](SECURITY.zh-CN.md)

# Security Policy

Keybox manages SSH private keys, key passphrases, login passwords, and kubeconfigs; credential security is a core goal of this project. Thank you for helping disclose security issues responsibly.

## Supported Versions

| Version | Receives security updates |
| --- | --- |
| 1.0.x | Yes |

## Reporting a Vulnerability

**Do not report security issues through public issues.**

Please use GitHub's private vulnerability reporting on the repository page: **Security → Report a vulnerability**. Include as much of the following as possible:

- Affected version, operating system, and build method;
- Description of the issue and impact (for example, bypassing the MCP command allowlist, reading plaintext vault data, or unauthorized access to the local API);
- Minimal reproduction steps or proof of concept;
- Relevant logs, requests, or screenshots (remove real keys, passphrases, and tokens first).

We will acknowledge receipt as soon as possible, assess impact, and coordinate fix and disclosure timing. Please do not disclose vulnerability details publicly before a fix is released.

## Security Boundary and Scope

When evaluating a report, please refer to the [Security Model](docs/security.md) and [Known Limitations](docs/limitations.md). The following are known design boundaries rather than vulnerabilities:

- Files exported to `~/.ssh`, `~/.kube`, or written to `~/.ssh/config` are ordinary files readable by processes running as the same user and by AI agents; the vault's security boundary does not cover these exported files.
- Attackers with same-user privileges that can read process memory, debug the process, or modify local files are outside the threat model.
- A lost master password cannot be recovered; risks from weak master passwords or voluntarily disclosing the master password are borne by the user.
- The app listens only on `127.0.0.1` and targets single-machine, single-user use; other local processes accessing the loopback port still need the access token / Host validation / MCP authorization.
- Known capability gaps explicitly listed in the limitations document (such as no Windows jump tunnels or MCP supporting tools only) are not security issues.

We are especially interested in issues in the following areas:

- Vault encryption, KDF, field-level encryption, master password change re-encryption, and locking logic;
- Authentication, host-key verification, path validation, and credential lifecycle in SSH / SFTP / SCP / port forwarding / system ssh takeover;
- MCP endpoint authentication, command allowlist enforcement, authorization and auto-approval rules, risk-hint boundaries, and audit redaction;
- Local HTTP API token, Host / Origin / Content-Type validation, and access control while the UI is locked;
- Symlink and path traversal protections in file writes (key export, SSH config updates, kubeconfig export, temporary files).
