**English** | [简体中文](Kubernetes-zh-CN)

# Kubernetes

Full details: `docs/kubernetes.md`, `docs/limitations.md`.

## kubeconfig Vault

- Scan top-level regular files in `.kube` (configurable via `--kube-dir`; skip subdirectories / cache and symlinks; 1 MiB per-file limit).
- Parse current context, cluster / context / user counts, and server address; mark imported / importable / update / invalid.
- Import stores content encrypted with AES-256-GCM (`kube_configs.content_enc`); DB summaries hold no tokens or certificates. Deduplicate by content SHA-256; same filename with changed content updates the record.
- Export writes regular files (`0600`, `O_NOFOLLOW`, new directory `0700`); identical content succeeds without rewriting; differing content requires explicit overwrite confirmation; deleting a vault record never touches local files.

## Cluster Entries and Structured Editing

- One card per kubeconfig current context showing filename, current context, server, counts, jump-host state.
- Edit Entry parses the kubeconfig into structured fields for item-by-item editing: top-level fields, clusters (`server`, TLS fields, CA data, extras), contexts (cluster / user references, namespace), users (token, tokenFile, username / password, client certificate / key, nested `exec` / `auth-provider`, arrays and objects).
- Sensitive fields masked by default; renaming contexts / clusters / users auto-syncs `current-context` and references.
- Validation before save: at least one cluster and context, unique names, existing references, correct field types, non-empty valid current-context.
- Structured save re-serializes YAML (double-quoted strings, sorted keys, comments dropped) or JSON (`dump(2)`), re-encrypts, updates SHA-256 / size / context / server / counts, and rejects duplicates with 409 `conflict`.
- Switching only `current_context` still rewrites only the top-level field, preserving YAML lines / comments / BOM / CRLF.
- Saving closes that cluster's pod terminal sessions and old jump tunnels.

## Jump-Host Access to Cluster API

- Configuring a jump host allows only hosts with the jump-host role (`jump_invalid` otherwise).
- `kubectl` runs through an internal ephemeral SSH tunnel through the full jump chain (each hop verifies known_hosts), listening on a random `127.0.0.1` port.
- kubectl uses the full temporary kubeconfig with `--server https://127.0.0.1:<port>` and adds `--tls-server-name <original cluster host>` for HTTPS so certificate verification is not downgraded.
- Tunnels are reused per cluster within the process only; stopped on config change, deletion, vault lock, or exit.

## Pods

- `GET /api/kube/configs/:id/pods` runs the fixed `kubectl get pods --all-namespaces -o json` (20s timeout) and builds pod cards: phase, Ready fraction, restarts, node, Pod IP, uptime, containers, waiting / terminated reasons.
- Refresh re-probes; errors map to `kubectl_failed` / `kubectl_timeout` with retry entry.

## Built-in Pod Terminal

- `POST /api/kube/configs/:id/pods/sessions` validates namespace / pod / container (limits 63 / 253, no whitespace, slashes, or leading `-`).
- Writes temp kubeconfig under `<data-dir>/tmp/connect` (`0700` dir, `0600` file, random filename), runs `kubectl exec -it` in a local PTY (`forkpty`, prefers bash over sh), streams via SSE (`/stream`, `/input` base64, `/resize`).
- Child exit or session close stops kubectl, removes temp kubeconfig, and sends exit event; stale files older than 24 hours cleaned on next connect.
- System-terminal method retained at `POST /api/kube/configs/:id/pods/connect` (script `trap` cleans temp kubeconfig).

## Safety Rules

- MCP `kubectl` and pod probing / terminal all generate temp kubeconfigs via `kube_ops` under `<data-dir>/tmp/kube` (`0700` dir, `0600`, `O_NOFOLLOW`, deleted immediately after use).
- Local auth plugins blocked: if any `users[].user` contains `exec` or `auth-provider`, all paths return 409 `kube_local_auth_forbidden` without starting kubectl or running plugins. Use static tokens or client certificates instead.
- `kubectl` path defaults to PATH or `KEYBOX_KUBECTL`.
