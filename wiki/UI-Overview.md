**English** | [简体中文](UI-Overview-zh-CN)

# UI Overview

Keybox is a native desktop app with a dark navigation rail on the left and a light operational workspace on the right. The screenshots below use synthetic demo data (`example.com`, `10.10.0.x`, `demo-cluster`, dummy secrets); no real keys, hosts, or credentials are shown.

> **Design principle:** The UI makes the security boundary visible — a locked vault renders nothing, secrets stay masked until explicitly revealed, MCP requests show the exact command list and risk hints, and security policies expose allow / deny / approve at every scope.

## Lock Screen and Vault Unlock

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-lock.png" alt="Keybox lock screen with master password input and Touch ID prompt" width="100%">
</p>

The vault always starts locked. Unlock it with the master password, or with Touch ID on macOS after biometric unlock has been enabled. The lock screen states that data stays local, shows key / host counts, and indicates whether Touch ID will be enabled after the first successful unlock. No vault data is rendered while locked.

## Workspace Overview

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-dashboard.png" alt="Keybox workspace dashboard with vault summary, active keys, hosts, rotation reminders, and recent activity" width="100%">
</p>

The dashboard summarizes the current vault at a glance: active keys, pending rotations, remote hosts, and deployments to `~/.ssh`. The ephemeral-key panel shows the remaining lifetime of temporary keys, while rotation reminders and the recent activity feed surface key, host, and vault changes. The left rail groups the main workspaces: Overview, Keys, Remote Hosts, Password Vault, Proxy Settings, Kubernetes, Port Forwarding, SSH Terminal, MCP Interface, Activity Log, and Settings.

## Keys

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-keys.png" alt="Keybox key list showing algorithms, fingerprints, passphrase state, lifecycle, and export actions" width="100%">
</p>

The key workspace lists every vault key with its algorithm, SHA-256 fingerprint, status, passphrase state, and lifecycle (long-term, rotation schedule, or temporary countdown). Filters cover all, active, temporary, pending rotation, and disabled keys. New keys or temporary keys can be created here, and each row offers explicit export and rotation actions. Exported files are ordinary files outside the vault boundary.

## Remote Hosts

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-hosts.png" alt="Keybox remote host cards grouped by environment with jump-host badges and quick actions" width="100%">
</p>

Remote hosts are organized into groups such as Production and Staging, with search, status filters, and sorting controls. Each card shows the hostname, address, user, bound key or password source, jump-host relationship, and one-click actions for connecting, probing reachability, opening the terminal, transferring files, editing, or deleting. Host credentials never appear in the card list.

## Password Vault

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-passwords.png" alt="Keybox account password vault with groups, masked passwords, and MCP authorization tags" width="100%">
</p>

The password vault stores account entries with name, account, password, URL, group, and notes. Cards keep passwords masked and offer reveal, copy-password, and copy-account actions. Each entry also shows its MCP authorization tag (for example, disabled), making per-entry agent access policy visible at a glance.

## Kubernetes

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-kubernetes.png" alt="Keybox Kubernetes cluster entries with kubeconfig metadata, jump proxy options, and Pod entry action" width="100%">
</p>

The Kubernetes workspace manages kubeconfig files imported into the vault. Each cluster entry shows the current context, API server, context / cluster / user counts, connection mode (direct or through a jump host), and actions to edit, configure a jump host, export, or delete. Entries open into the Pods view for container access through the built-in pod terminal.

## Built-in SSH Terminal

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-terminal.png" alt="Keybox built-in SSH terminal welcome screen" width="100%">
</p>

The built-in SSH terminal opens tabbed sessions backed by `xterm.js` rendering and `libssh2` transport. Credentials come directly from the vault, so there is no need to copy private keys or passwords into a shell. Files can be dragged into the terminal to upload them, SCP/SFTP transfers are supported, and the first connection to a host asks the user to verify the host key before it is stored in Keybox's own `known_hosts` database.

## Port Forwarding

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-forwards.png" alt="Keybox SSH port forwarding rule bound to loopback and routed through a jump host" width="100%">
</p>

Port-forwarding rules map a local loopback port (`127.0.0.1`) through an SSH host or jump chain to an internal target, such as `127.0.0.1:15432 -> 127.0.0.1:5432` via `prod-bastion`. The card shows running state and active / cumulative connection counts, with start, edit, and delete controls. Listeners bind loopback only and each incoming connection establishes its own authenticated SSH session.

## MCP Interface

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-mcp.png" alt="Keybox MCP page with loopback endpoint, agent configuration example, and curl examples" width="100%">
</p>

The MCP workspace surfaces the loopback-only endpoint, authorization request and status polling URLs, and Bearer authentication header. It provides copyable agent configuration snippets and curl examples so external agents can connect without revealing vault credentials. Pending requests and approved grants stay visible in the app and are revoked when the vault locks.

## MCP Client Approval Dialog

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-mcp-dialog.png" alt="Keybox MCP client approval dialog listing requested commands, risk hints, grant duration, and approve or deny buttons" width="100%">
</p>

Every MCP authorization request can open a global approval dialog that lists the client identity, requester message, risk hints, and the exact commands being requested. In this example the agent asks for `list_hosts` and a sudo `ssh_exec` (`systemctl restart web` on `web-01`), so the dialog flags two high-risk reasons. The user chooses the grant duration and explicitly approves or denies the request; approving grants a short-lived token scoped to those exact commands only.

## Security Policies

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-settings-security.png" alt="Keybox security policy settings with global defaults and group overrides for risk levels and SSH takeover" width="100%">
</p>

The security policy editor defines allow / deny / approve behavior for each risk level (none, low, high) and for system SSH takeover. Policies can be set globally as defaults, overridden per host group, and overridden again per device. Unset levels inherit from the next level up, so the precedence chain is explicit: device overrides group, and group overrides global.

## Related Pages

- [Features](Features)
- [Agent Isolation](Agent-Isolation)
- [Security](Security)
- [MCP](MCP)
- [SSH and Terminal](SSH-and-Terminal)
- [Kubernetes](Kubernetes)
