**English** | [简体中文](SSH-and-Terminal-zh-CN)

# SSH and Terminal

Full details: `docs/ssh.md`, `docs/development.md`, `docs/limitations.md`.

## Importing from `~/.ssh`

- Parse `~/.ssh/config` (`Host`, `HostName`, `User`, `Port`, `IdentityFile`, `Include` with wildcards, token expansion) and `known_hosts` plaintext hostnames.
- Bind existing vault keys by fingerprint; optionally import referenced private keys together. Key files outside the SSH directory are never read.
- Duplicate entries and wildcards are skipped; the whole process is read-only.

## Built-in SSH Client

- Tabbed terminal (libssh2 + xterm.js) with multi-session support and SSE streaming.
- Uses vault-bound keys (including passphrase-encrypted keys) or host login passwords; supports password and keyboard-interactive fallback.
- Host keys verified against Keybox's SQLite `known_hosts` table (never `~/.ssh/known_hosts`); unknown or mismatched keys suspend the connection and pop a global confirmation dialog. Hosts can set `ignore_known_hosts`.
- Jump hosts: per-hop tunnels (`direct-tcpip`), each hop independently verifies host keys and authenticates; max 8 levels; cycles blocked.
- Cancellable connections via `connect_id`; probe-failed hosts are blocked (`host_unreachable`).
- Fullscreen mode with auto-hiding tab bar (8px top-edge trigger or center handle).
- Recent connections list (manual sessions only; Ping probes do not update last-connected time).

## File Transfer

- SFTP directory browsing, remote mkdir, local directory panel with direct path input.
- SCP batch upload / download for files and recursive directories, per-job progress and byte counts.
- Drag-and-drop from system to remote area / terminal, and between local and remote panes.
- Uploads validate relative paths, skip symlinks when expanding local directories, open files with `O_NOFOLLOW`; downloads refuse symlink targets.
- Browser-uploaded files staged under `<data-dir>/tmp/uploads` (`0700`) and deleted after job completion.

## Public-Key Deployment

- `POST /api/hosts/:id/deploy-key` (or UI dialog): choose or create a key, authenticate with login password (or saved password), append public key to remote `~/.ssh/authorized_keys` via SFTP.
- Supports optional host binding after deploy and optional local export to `~/.ssh`.
- Deduplicates by key type + base64 (supports `options` prefixes), preserves existing content / permissions, new `.ssh` `0700` and `authorized_keys` `0600`, atomic rename with fallback, rejects symlinks / non-regular files.
- Works through jump chains; probe-failed hosts are blocked.

## Port Forwarding

- Local forwarding only (`127.0.0.1`); each rule selects host / jump host, local port, target host and port.
- Each inbound connection independently opens an authenticated SSH session and forwards via `direct-tcpip`.
- Duplicate local ports rejected; editing a running rule stops the old tunnel; vault lock or host deletion stops tunnels.
- Persistent (`auto_start`) rules auto-retry and recover after disconnects, lock/unlock, and app restarts.

## System ssh Takeover

- Settings switch rewrites `~/.ssh/config` with managed directives (`# keybox-managed`), removing exported key `IdentityFile` entries for managed hosts.
- Key auth: per-host Unix sockets (`0600`, `/tmp/keybox-<uid>-<hash>`) implementing the OpenSSH agent protocol; keys are decrypted only to sign and then zeroed. Supports `session-bind@openssh.com`.
- Password auth: `.keybox/bin/ssh` wrapper and `keybox-askpass` helper added to login shell `PATH`; prompts are answered only for approved Keybox password hosts.
- Three-layer security policy (`ssh_mode`: `allow` / `deny` / `approve`) with per-terminal-session approval dialog; `ignore_known_hosts` writes `StrictHostKeyChecking no` and `UserKnownHostsFile /dev/null`.
- macOS / Linux direct hosts only; works only while Keybox runs and the vault is unlocked.

## MAC Auto-Detection and Merge

- On successful built-in SSH login, best-effort reads remote NIC MAC (`/sys/class/net/*/address`, `ifconfig -a`, `ip link`, ~1s timeout).
- If another host shares the MAC, a global dialog offers Merge / Not Now.
- Merge keeps the connected host, merges missing credentials, sudo password, group, jump role, Kubernetes kind, probe status, last-connected time, notes, migrates references in a transaction, stops the duplicate's port forwards, and logs `host.merge`; Not Now suppresses only for this process.
