**English** | [简体中文](Agent-Isolation-zh-CN)

# Built to Govern Agent Permissions: Risks and Isolation

Keybox is not built to make agents more powerful. It exists so that teams can give LLMs and external agents access to SSH and Kubernetes capabilities **without handing over the credentials that make those capabilities possible**.

The boundary is simple: private keys, passphrases, host passwords, and kubeconfig bodies stay inside a local encrypted vault and controlled in-memory connections. Agents only submit requests for explicitly named commands and receive execution output — never keys, passwords, or kubeconfig contents.

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/agent-isolation.svg" alt="Agent risk and Keybox isolation boundary" width="100%">
</p>

## Why Agent Permissions Need Isolation

Once an agent can call tools, run shell commands, and reach servers, its failures are no longer just wrong answers: they become real operations on production systems.

| Agent risk | Typical scenario | Potential impact | Keybox isolation |
| --- | --- | --- | --- |
| Prompt injection & privilege abuse | Agent reads a malicious webpage, issue, or repository file and is tricked into running an unauthorized command | Unapproved operations on servers or clusters | Explicit command lists; exact matching; human approval; `-32004` rejection without execution |
| Credential & token exposure | `~/.ssh` keys, `~/.kube` configs, env vars, or logs end up in the model context | Permanent credential leakage beyond the current task | Credentials stay in the vault; agents only receive tool output; secrets never enter prompts or logs |
| Lateral movement & destructive mistakes | One legitimate login is expanded into batch config edits, data deletion, service restarts, or jumps to other hosts | Blast radius across hosts and clusters | Device scope, sudo marker matching, risk hints, AI security pre-review, per-request approval |
| Audit black box | No least privilege and no per-command confirmation, making it hard to know who ran what and when | Incidents cannot be reconstructed or attributed | Redacted activity/request logs; explicit grant records; tokens revoked on vault lock |

## How Agent Actions Are Controlled

```mermaid
flowchart LR
  Agent["Agent / LLM"] -->|"request explicit commands only"| Gate["Keybox control boundary<br/>command allowlist · duration · device scope<br/>risk review · manual approval"]
  Gate -->|"short-lived token for approved commands only"| Exec["Controlled execution<br/>SSH / kubectl / port forward"]
  Vault[("Local encrypted vault<br/>AES-256-GCM")] -->|"decrypt in memory briefly, zero afterwards"| Exec
```

The agent never talks to SSH or Kubernetes directly with vault credentials. It talks to Keybox, and Keybox decides whether a specific, already-authorized action may be performed.

## Four Isolation Layers

```mermaid
flowchart TB
  subgraph Untrusted["Untrusted: Agent / LLM / IDE extension"]
    Input["Web pages, issues, repository content<br/>(possible prompt injection)"] -.-> Request["Tool call request"]
  end

  subgraph Control["Keybox control boundary"]
    direction TB
    Endpoint["Loopback-only MCP endpoint<br/>127.0.0.1:17321"]
    Match["Exact command allowlist<br/>host + command + sudo flag + kubectl args"]
    Review["Risk analysis + optional AI pre-review"]
    Grant["Manual approval / fingerprint auto-approval<br/>duration + device scope + command scope"]
    Endpoint --> Match --> Review --> Grant
  end

  subgraph Runtime["Controlled execution"]
    SSH["libssh2 SSH / jump tunnels / SFTP / SCP"]
    Kube["kubectl / Pod terminal<br/>temp kubeconfig 0600, removed afterwards"]
    Local["sudo via stdin / port forwarding on 127.0.0.1 only"]
  end

  Vault[("Encrypted vault<br/>private keys, passphrases, passwords, kubeconfigs")]
  Request --> Endpoint
  Grant -->|"only exact approved commands"| Runtime
  Vault -->|"credentials decrypted only inside Keybox process memory"| Runtime
```

1. **Credential isolation** — The master password is stretched with scrypt; private keys, passphrases, host/sudo passwords, password-vault entries, and kubeconfigs are encrypted per field with AES-256-GCM. Agents receive execution output, never credential plaintext.
2. **Permission isolation** — Every MCP authorization request must state an explicit command list (1–64 entries), duration, and requester fingerprint. `ssh_exec` matches host ID + exact command text + `sudo` flag; `kubectl` matches resolved config ID + exact argument array. Unauthorized tools return `-32002`, unlisted commands return `-32004` without execution, and password-vault retrieval always requires manual approval.
3. **Execution isolation** — Credentials are decrypted only briefly in Keybox process memory and zeroed after use. Sudo passwords are written to `sudo -S` stdin rather than command lines, jump tunnels and local-only port forwards (`127.0.0.1`) are managed by Keybox, temporary kubeconfigs are `0600` and deleted after use, and local kubectl auth plugins (`exec` / `auth-provider`) are blocked.
4. **Audit and locking** — Activity logs and request audit logs are recursively redacted. Locking the main UI keeps already-authorized agent calls running but stops new approvals; locking the vault revokes every MCP token and auto-approval rule immediately.

## Threat Model and Boundary

**Keybox aims to limit what an untrusted or compromised agent can obtain and do:**

- An agent cannot read private keys, passphrases, host passwords, or kubeconfig bodies from the vault or MCP tools.
- An agent cannot execute commands outside its approved command list, even if its prompt is injected or it tries different arguments.
- An agent cannot silently escalate to sudo or another host / cluster outside the approved device scope.
- Tokens are revoked on vault lock, and sensitive data is excluded from logs and error messages.

**Keybox does not claim to protect against:**

- Same-user processes reading exported files: keys exported to `~/.ssh`, kubeconfigs exported to `~/.kube`, and entries written to `~/.ssh/config` are ordinary files readable by the same user and by AI agents. **They are not part of the vault's isolation boundary.**
- Attackers with access to the unlocked vault master key, Keybox process memory, root privileges, or a weak/stolen master password.
- An agent that has already been granted broad commands and destructive operations — authorization limits the allowlist, but the user must still review what is approved.

> **Practical rule:** If the goal is to keep credentials away from agents, leave keys in the vault and operate through the built-in terminal or MCP allowlists. Do not export private keys for agent use.

## Related Pages

- [Security](Security)
- [MCP](MCP)
- [SSH and Terminal](SSH-and-Terminal)
- [Kubernetes](Kubernetes)
- [Limitations](Limitations)
