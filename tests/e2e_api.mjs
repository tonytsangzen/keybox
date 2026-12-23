#!/usr/bin/env node
// End-to-end HTTP API test for Keymaker.
// Usage: node tests/e2e_api.mjs   (KEYMAKER_BIN overrides the binary path)
import { spawn, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const binary = process.env.KEYMAKER_BIN || path.join(root, 'build', 'keymaker');
if (!fs.existsSync(binary)) {
  console.error(`Keymaker binary not found at ${binary}. Build the project first.`);
  process.exit(2);
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'keymaker-e2e-'));
const dataDir = path.join(tmp, 'data');
const sshDir = path.join(tmp, 'ssh');
const kubeDir = path.join(tmp, 'kube');

let passed = 0;
let failed = 0;
const check = (cond, message) => {
  if (cond) passed += 1;
  else {
    failed += 1;
    console.error(`  [FAIL] ${message}`);
  }
};
const eq = (got, want, message) => check(got === want, `${message} (got ${JSON.stringify(got)}, want ${JSON.stringify(want)})`);
const step = (name) => console.log(`== ${name}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function shellQuote(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`;
}
function haveSshKeygen() {
  try {
    execFileSync('ssh-keygen', ['-?'], { stdio: 'ignore' });
    return true;
  } catch (e) {
    return e.code !== 'ENOENT';
  }
}
const HAS_SSH_KEYGEN = haveSshKeygen();
let DatabaseSync = null;
try {
  ({ DatabaseSync } = await import('node:sqlite'));
} catch {
  /* node:sqlite unavailable on older Node versions; history checks are skipped */
}
function sshKeygenPub(file, passphrase) {
  return execFileSync('ssh-keygen', ['-y', '-P', passphrase, '-f', file], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .join(' ');
}
function sshKeygenFingerprint(pubFile) {
  const out = execFileSync('ssh-keygen', ['-lf', pubFile], { encoding: 'utf8' });
  return out.trim().split(/\s+/)[1];
}
function sshKeygenGenerate(file, args) {
  execFileSync('ssh-keygen', ['-q', ...args, '-f', file], { stdio: 'ignore' });
}

let proc = null;
let stdout = '';
let sshdFixture = null;
let sshdFixtureRan = false;

function waitForPort(port, timeoutMs = 4000) {
  const started = Date.now();
  return new Promise((resolve) => {
    const attempt = () => {
      const sock = net.connect({ host: '127.0.0.1', port });
      sock.once('connect', () => {
        sock.destroy();
        resolve(true);
      });
      sock.once('error', () => {
        sock.destroy();
        if (Date.now() - started > timeoutMs) resolve(false);
        else setTimeout(attempt, 40);
      });
    };
    attempt();
  });
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function startSshd(dir) {
  if (!HAS_SSH_KEYGEN || process.platform === 'win32' || !fs.existsSync('/usr/sbin/sshd')) return null;
  const username = process.env.USER || process.env.LOGNAME || os.userInfo().username;
  if (!username) return null;
  fs.mkdirSync(dir, { recursive: true });
  const port = await freePort();
  const hostKey = path.join(dir, 'hostkey');
  const authorized = path.join(dir, 'authorized_keys');
  const config = path.join(dir, 'sshd_config');
  const logPath = path.join(dir, 'sshd.log');
  try {
    sshKeygenGenerate(hostKey, ['-t', 'ed25519', '-N', '']);
  } catch {
    return null;
  }
  fs.chmodSync(hostKey, 0o600);
  fs.writeFileSync(authorized, '', { mode: 0o600 });
  fs.writeFileSync(
    config,
    [
      `Port ${port}`,
      'ListenAddress 127.0.0.1',
      `HostKey ${hostKey}`,
      `PidFile ${path.join(dir, 'sshd.pid')}`,
      `AuthorizedKeysFile ${authorized}`,
      'PasswordAuthentication no',
      'KbdInteractiveAuthentication no',
      'UsePAM no',
      'StrictModes no',
      'Subsystem sftp internal-sftp',
      'PermitRootLogin no',
    ].join('\n') + '\n',
  );
  const logFd = fs.openSync(logPath, 'w');
  const proc = spawn('/usr/sbin/sshd', ['-D', '-e', '-f', config], { stdio: ['ignore', logFd, logFd] });
  const up = await waitForPort(port);
  if (!up) {
    try {
      proc.kill('SIGTERM');
    } catch {
      /* ignore */
    }
    return null;
  }
  return {
    port,
    username,
    authorized,
    logPath,
    proc,
    stop() {
      try {
        proc.kill('SIGTERM');
      } catch {
        /* ignore */
      }
      try {
        fs.closeSync(logFd);
      } catch {
        /* ignore */
      }
    },
  };
}


async function main() {
  // On macOS, put a fake `open` first on PATH so the real terminal-launch path is exercised
  // without opening a Terminal window.
  const fakeOpenRecord = path.join(tmp, 'open-args.txt');
  const fakeBin = path.join(tmp, 'fakebin');
  fs.mkdirSync(fakeBin, { recursive: true });
  let spawnEnv = { ...process.env, PATH: `${fakeBin}:${process.env.PATH || ''}` };
  // Fake kubectl used by the MCP kubectl tool checks; records argv and the temp kubeconfig it received.
  const kubectlCapture = path.join(tmp, 'kubectl-capture.txt');
  const kubectlInteractiveFlag = path.join(tmp, 'kubectl-interactive.flag');
  const fakeKubectl = path.join(fakeBin, 'kubectl');
  const e2ePodsJson = JSON.stringify({
    apiVersion: 'v1',
    kind: 'List',
    items: [
      {
        metadata: { name: 'web-0', namespace: 'prod', creationTimestamp: new Date().toISOString() },
        spec: { nodeName: 'node-a', containers: [{ name: 'app', image: 'nginx:1.25' }] },
        status: {
          phase: 'Running',
          podIP: '10.244.0.5',
          hostIP: '10.0.0.8',
          startTime: new Date().toISOString(),
          containerStatuses: [{ name: 'app', ready: true, restartCount: 1, state: { running: {} } }],
        },
      },
      {
        metadata: { name: 'job-x', namespace: 'default', creationTimestamp: new Date().toISOString() },
        spec: { nodeName: 'node-b', containers: [{ name: 'worker', image: 'busybox' }, { name: 'sidecar', image: 'envoy' }] },
        status: {
          phase: 'Pending',
          reason: 'Unschedulable',
          message: '0/3 nodes are available',
          startTime: new Date().toISOString(),
          containerStatuses: [
            { name: 'worker', ready: false, restartCount: 0, state: { waiting: { reason: 'ContainerCreating' } } },
            { name: 'sidecar', ready: false, restartCount: 2, state: { waiting: { reason: 'ImagePullBackOff' } } },
          ],
        },
      },
    ],
  });
  fs.writeFileSync(
    fakeKubectl,
    [
      '#!/bin/sh',
      'KUBE_PATH=""',
      'prev=""',
      'for a in "$@"; do',
      '  if [ "$prev" = "--kubeconfig" ]; then KUBE_PATH="$a"; fi',
      '  prev="$a"',
      'done',
      '{',
      '  printf \'ARGS=%s\\n\' "$*"',
      '  printf \'KUBE_PATH=%s\\n\' "$KUBE_PATH"',
      '  if [ -n "$KUBE_PATH" ] && [ -f "$KUBE_PATH" ]; then',
      '    printf \'MODE=%s\\n\' "$(stat -f \'%Lp\' "$KUBE_PATH" 2>/dev/null)"',
      '    cat "$KUBE_PATH"',
      '  fi',
      `} > ${JSON.stringify(kubectlCapture)}`,
      'for a in "$@"; do if [ "$a" = "hang" ]; then exec sleep 30; fi; done',
      `case "$*" in *"get pods --all-namespaces -o json"*) printf '%s\n' ${JSON.stringify(e2ePodsJson)} ;; *"exec -it"*) if [ -f ${JSON.stringify(kubectlInteractiveFlag)} ]; then echo POD_FAKE_READY; while IFS= read -r line; do echo "POD_FAKE_ACK:$line"; case "$line" in *quit*) exit 0;; esac; done; else echo FAKE_KUBECTL_OK; fi ;; *) echo FAKE_KUBECTL_OK ;; esac`,
      'exit 0',
      '',
    ].join('\n'),
  );
  fs.chmodSync(fakeKubectl, 0o755);
  spawnEnv.KEYMAKER_KUBECTL = fakeKubectl;
  if (process.platform === 'darwin') {
    const fakeOpen = path.join(fakeBin, 'open');
    fs.writeFileSync(fakeOpen, `#!/bin/sh\nprintf '%s\\n' "$@" > ${JSON.stringify(fakeOpenRecord)}\nexit 0\n`);
    fs.chmodSync(fakeOpen, 0o755);
    delete spawnEnv.KEYMAKER_TERMINAL_APP;
  }
  proc = spawn(binary, ['--no-gui', '--port', '0', '--mcp-port', '0', '--probe-interval', '0', '--data-dir', dataDir, '--ssh-dir', sshDir, '--kube-dir', kubeDir, '--kdf-iterations', '1000'], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: spawnEnv,
  });
  proc.stderr.on('data', (d) => process.stderr.write(d));
  const { url, mcpUrl } = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`server did not start in time:\n${stdout}`)), 8000);
    proc.stdout.on('data', (d) => {
      stdout += d.toString();
      const m = stdout.match(/^KEYMAKER_URL=(.+)$/m);
      const mm = stdout.match(/^KEYMAKER_MCP_URL=(.+)$/m);
      if (m && mm) {
        clearTimeout(timer);
        resolve({ url: m[1].trim(), mcpUrl: mm[1].trim() });
      }
    });
    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`server exited early with code ${code}:\n${stdout}`));
    });
  });
  const parsed = new URL(url);
  const base = parsed.origin;
  const token = parsed.searchParams.get('token');
  const mcpParsed = new URL(mcpUrl);
  const mcpBase = mcpParsed.origin;

  async function rawAt(origin, method, pathname, { body, headers = {}, auth = true } = {}) {
    const res = await fetch(origin + pathname, {
      method,
      headers: {
        ...(auth ? { 'X-Keymaker-Token': token } : {}),
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...headers,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      /* non-JSON response */
    }
    return { status: res.status, json, text, headers: res.headers };
  }
  const raw = (method, pathname, opts) => rawAt(base, method, pathname, opts);
  const mcpRaw = (method, pathname, opts) => {
    if (pathname === '/mcp/auth/request' && method === 'POST' && opts?.body && typeof opts.body === 'object' && !('fingerprint' in opts.body)) {
      const fp = `e2e-fp-${String(opts.body.client_name || 'default').replace(/[^A-Za-z0-9_-]/g, '')}-0001`;
      return rawAt(mcpBase, method, pathname, { ...opts, body: { ...opts.body, fingerprint: fp } });
    }
    return rawAt(mcpBase, method, pathname, opts);
  };
  const api = (method, pathname, body) => raw(method, `/api${pathname}`, { body });
  const data = (res) => {
    if (!res.json || !res.json.ok) throw new Error(`API failed (${res.status}): ${res.text}`);
    return res.json.data;
  };
  const errCode = (res) => res.json?.error?.code;

  // -------------------------------------------------------------------------
  step('static UI + token + host checks');
  const index = await raw('GET', '/', { auth: false });
  eq(index.status, 200, 'GET / returns 200');
  check(index.text.includes('<div id="root"></div>'), 'index.html served');
  check((index.headers.get('content-security-policy') || '').includes("default-src 'self'"), 'CSP header present on index');
  const assetMatch = index.text.match(/\/assets\/[A-Za-z0-9._-]+\.js/);
  check(Boolean(assetMatch), 'index references a bundled JS asset');
  if (assetMatch) {
    const asset = await raw('GET', assetMatch[0], { auth: false });
    eq(asset.status, 200, 'embedded JS asset served');
    check((asset.headers.get('content-type') || '').includes('javascript'), 'JS asset content-type');
  }
  const noToken = await raw('GET', '/api/status', { auth: false });
  eq(noToken.status, 401, 'API without token -> 401');
  eq(errCode(noToken), 'unauthorized', 'missing token error code');
  const badHost = await new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port: parsed.port, path: '/api/status', method: 'GET', headers: { Host: 'evil.example', 'X-Keymaker-Token': token } },
      (res) => {
        res.resume();
        res.on('end', () => resolve({ status: res.statusCode }));
      },
    );
    req.on('error', reject);
    req.end();
  });
  eq(badHost.status, 403, 'non-loopback Host header rejected');
  const unknownApi = await api('GET', '/does-not-exist');
  eq(unknownApi.status, 404, 'unknown API route -> JSON 404');
  eq(errCode(unknownApi), 'not_found', 'unknown API error code');

  // -------------------------------------------------------------------------
  step('vault setup / lock / unlock');
  let st = data(await api('GET', '/status'));
  eq(st.initialized, false, 'fresh vault not initialized');
  eq(st.unlocked, false, 'fresh vault locked');
  eq((await api('POST', '/vault/unlock', { password: 'whatever' })).status, 409, 'unlock before setup -> 409');
  eq(errCode(await api('POST', '/vault/setup', { password: 'short' })), 'invalid_input', 'short master password rejected');
  const MASTER1 = 'e2e-master-pass-1';
  st = data(await api('POST', '/vault/setup', { password: MASTER1 }));
  eq(st.initialized, true, 'vault initialized');
  eq(st.unlocked, true, 'vault unlocked after setup');
  eq(errCode(await api('POST', '/vault/setup', { password: MASTER1 })), 'already_initialized', 'second setup rejected');
  data(await api('POST', '/vault/lock'));
  eq(errCode(await api('GET', '/keys')), 'vault_locked', 'locked vault rejects /keys');
  eq((await api('POST', '/vault/unlock', { password: 'wrong-password' })).status, 401, 'wrong master -> 401');
  data(await api('POST', '/vault/unlock', { password: MASTER1 }));

  // -------------------------------------------------------------------------
  step('create / export / passphrase');
  const created = data(await api('POST', '/keys', { name: 'deploy-prod', type: 'ed25519', generate_passphrase: true, rotate_after_days: 90 }));
  const key1 = created.key;
  const pass1 = created.generated_passphrase;
  eq(key1.status, 'active', 'new key active');
  eq(key1.type_id, 'ed25519', 'new key type');
  eq(key1.passphrase_known, true, 'generated passphrase stored');
  check(typeof pass1 === 'string' && pass1.length === 29, 'generated passphrase length 29');
  eq(data(await api('POST', `/keys/${key1.id}/reveal-passphrase`)).passphrase, pass1, 'revealed passphrase matches');

  const exported = data(await api('POST', `/keys/${key1.id}/export`, {}));
  const depPath = exported.deployment.path;
  eq(depPath, path.join(sshDir, 'id_ed25519_deploy_prod'), 'auto export filename');
  eq(exported.deployment.state, 'ok', 'deployment state ok');
  check(fs.existsSync(depPath) && fs.existsSync(`${depPath}.pub`), 'private + .pub files exist');
  eq(fs.statSync(depPath).mode & 0o777, 0o600, 'private key mode 0600');
  eq(fs.statSync(`${depPath}.pub`).mode & 0o777, 0o644, 'public key mode 0644');
  eq(fs.statSync(sshDir).mode & 0o777, 0o700, 'ssh dir mode 0700');
  eq(fs.readFileSync(`${depPath}.pub`, 'utf8'), `${key1.public_key} ${key1.comment}\n`, '.pub content includes comment');
  eq(errCode(await api('POST', `/keys/${key1.id}/export`, { filename: 'id_ed25519_deploy_prod' })), 'file_exists', 'export without overwrite conflicts');
  eq(errCode(await api('POST', `/keys/${key1.id}/export`, { filename: '../escape' })), 'invalid_input', 'path traversal filename rejected');
  if (HAS_SSH_KEYGEN) {
    eq(sshKeygenPub(depPath, pass1), key1.public_key, 'ssh-keygen derives matching public key from exported encrypted key');
    eq(sshKeygenFingerprint(`${depPath}.pub`), key1.fingerprint, 'ssh-keygen fingerprint matches');
  }

  const extra = data(await api('POST', '/keys', { name: 'extra-ecdsa', type: 'ecdsa-p256', passphrase: 'Custom-Pass-1', comment: 'ops@e2e' }));
  const key2 = extra.key;
  check(!('generated_passphrase' in extra), 'no generated passphrase for custom key');
  const ex2 = data(await api('POST', `/keys/${key2.id}/export`, { filename: 'id_ecdsa_extra' }));
  if (HAS_SSH_KEYGEN) {
    eq(sshKeygenPub(ex2.deployment.path, 'Custom-Pass-1'), key2.public_key, 'custom-passphrase ecdsa key verified by ssh-keygen');
    let emptyPassWorksBeforeClear = true;
    try {
      sshKeygenPub(ex2.deployment.path, '');
    } catch {
      emptyPassWorksBeforeClear = false;
    }
    eq(emptyPassWorksBeforeClear, false, 'exported custom-passphrase key needs a passphrase before clear');
  }
  // Clearing the passphrase also rewrites untouched deployed private key files to the unencrypted form.
  const clearedKey2 = data(await api('POST', `/keys/${key2.id}/passphrase`, { action: 'clear' }));
  eq(clearedKey2.key.has_passphrase, false, 'key2 passphrase cleared');
  eq(clearedKey2.updated_deployments, 1, 'clearing passphrase syncs untouched deployed private key');
  eq(clearedKey2.warnings.length, 0, 'clearing passphrase sync has no warnings');
  if (HAS_SSH_KEYGEN) {
    eq(sshKeygenPub(ex2.deployment.path, ''), key2.public_key, 'deployed private key works without passphrase after clear');
  }

  // change passphrase + re-export
  const changed = data(await api('POST', `/keys/${key1.id}/passphrase`, { action: 'set', passphrase: 'Changed-Pass-9' }));
  check(changed.warnings.length > 0, 'passphrase change warns about stale deployments');
  eq(data(await api('POST', `/keys/${key1.id}/reveal-passphrase`)).passphrase, 'Changed-Pass-9', 'new passphrase stored');
  data(await api('POST', `/keys/${key1.id}/export`, { filename: 'id_ed25519_deploy_prod', overwrite: true }));
  if (HAS_SSH_KEYGEN) {
    eq(sshKeygenPub(depPath, 'Changed-Pass-9'), key1.public_key, 're-exported key uses new passphrase');
    let oldPassWorks = true;
    try {
      sshKeygenPub(depPath, pass1);
    } catch {
      oldPassWorks = false;
    }
    eq(oldPassWorks, false, 'old passphrase no longer unlocks re-exported key');
  }

  // -------------------------------------------------------------------------
  step('hosts + rotation');
  const host1 = data(await api('POST', '/hosts', { name: 'Prod Web', hostname: '10.0.0.10', port: 2222, username: 'deploy', auth_type: 'key', key_id: key1.id, notes: 'web tier' })).host;
  eq(host1.key_id, key1.id, 'host bound to key');
  {
    const sudoHost = data(await api('POST', '/hosts', { name: 'Sudo Host', hostname: '10.0.0.11', username: 'ops', auth_type: 'key', key_id: key1.id, sudo_password: 'E2E-Sudo-Pass-1' })).host;
    eq(sudoHost.has_sudo_password, true, 'host sudo password flag returned');
    check(!JSON.stringify(sudoHost).includes('E2E-Sudo-Pass-1'), 'host API never returns sudo password');
    if (DatabaseSync) {
      const db = new DatabaseSync(path.join(dataDir, 'keymaker.db'));
      const row = db.prepare('SELECT sudo_password_enc FROM hosts WHERE id = ?').get(sudoHost.id);
      db.close();
      check(String(row.sudo_password_enc).startsWith('v1:') && !String(row.sudo_password_enc).includes('E2E-Sudo-Pass-1'), 'sudo password stored encrypted in vault');
    }
    const kept = data(await api('PATCH', `/hosts/${sudoHost.id}`, { notes: 'keep sudo' })).host;
    eq(kept.has_sudo_password, true, 'host update without sudo_password keeps it');
    const replaced = data(await api('PATCH', `/hosts/${sudoHost.id}`, { sudo_password: 'E2E-Sudo-Pass-2' })).host;
    eq(replaced.has_sudo_password, true, 'host update replaces sudo password');
    const cleared = data(await api('PATCH', `/hosts/${sudoHost.id}`, { sudo_password: null })).host;
    eq(cleared.has_sudo_password, false, 'host update clears sudo password with null');
    eq(errCode(await api('PATCH', `/hosts/${sudoHost.id}`, { sudo_password: 'bad\npw' })), 'invalid_input', 'host sudo password rejects newline');
    eq(errCode(await api('PATCH', `/hosts/${sudoHost.id}`, { sudo_password: 123 })), 'invalid_input', 'host sudo password rejects non-string');
    data(await api('DELETE', `/hosts/${sudoHost.id}`));
  }
  eq(errCode(await api('POST', '/hosts', { name: 'bad', hostname: 'h', port: 70000, username: 'u', auth_type: 'key', key_id: key1.id })), 'invalid_input', 'invalid port rejected');
  const rot = data(await api('POST', `/keys/${key1.id}/rotate`, { passphrase_mode: 'generate', replace_deployments: true, migrate_hosts: true }));
  const key3 = rot.key;
  const pass3 = rot.generated_passphrase;
  eq(key3.rotated_from, key1.id, 'rotated_from link');
  check(key3.id !== key1.id, 'rotation creates a new key id');
  check(typeof pass3 === 'string' && pass3.length === 29, 'rotation generated passphrase');
  eq(rot.migrated_hosts, 1, 'rotation migrated one host');
  eq(rot.replaced_paths.length, 1, 'rotation replaced one deployment');
  const oldKey = data(await api('GET', `/keys/${key1.id}`));
  eq(oldKey.status, 'rotated', 'old key marked rotated');
  eq(oldKey.replaced_by, key3.id, 'replaced_by link');
  eq(oldKey.deployments.length, 0, 'old key deployments cleared');
  const hostsNow = data(await api('GET', '/hosts')).hosts;
  eq(hostsNow[0].key_id, key3.id, 'host migrated to new key');
  eq(fs.readFileSync(`${depPath}.pub`, 'utf8').trim().split(/\s+/).slice(0, 2).join(' '), key3.public_key, 'deployed .pub now holds rotated key');
  if (HAS_SSH_KEYGEN) {
    eq(sshKeygenPub(depPath, pass3), key3.public_key, 'deployed file re-encrypted with rotated passphrase');
  }
  eq((await api('POST', `/keys/${key1.id}/export`, {})).status, 409, 'rotated key cannot be exported');
  eq(data(await api('POST', `/keys/${key3.id}/reveal-passphrase`)).passphrase, pass3, 'rotated passphrase stored');

  // password host + reveal
  const host2 = data(await api('POST', '/hosts', { name: 'DB Primary', hostname: '10.0.0.20', username: 'postgres', auth_type: 'password', password: 'Db-Secret-9' })).host;
  eq(host2.has_password, true, 'password host has stored password');
  eq(host2.activity, 'never', 'new host without probes is never-connected');
  eq(data(await api('POST', `/hosts/${host2.id}/reveal-password`)).password, 'Db-Secret-9', 'host password reveal');
  data(await api('PATCH', `/hosts/${host2.id}`, { password: 'Db-Secret-10' }));
  eq(data(await api('POST', `/hosts/${host2.id}/reveal-password`)).password, 'Db-Secret-10', 'host password updated');

  // TCP probe against a local fake SSH banner
  const bannerServer = net.createServer((socket) => {
    socket.write('SSH-2.0-KeymakerE2E\r\n');
    socket.end();
  });
  await new Promise((resolve) => bannerServer.listen(0, '127.0.0.1', resolve));
  const probePort = bannerServer.address().port;
  const probeHost = data(await api('POST', '/hosts', { name: 'Fake SSH', hostname: '127.0.0.1', port: probePort, username: 'tester', auth_type: 'password', password: 'pw' })).host;
  const probe = data(await api('POST', `/hosts/${probeHost.id}/test`));
  eq(probe.ok, true, 'TCP probe succeeds');
  eq(probe.banner, 'SSH-2.0-KeymakerE2E', 'TCP probe reads SSH banner');
  check(probe.latency_ms >= 0, 'TCP probe latency reported');
  eq(probe.host.activity, 'active', 'successful probe marks host active');
  eq(data(await api('GET', '/hosts')).hosts.find((h) => h.id === probeHost.id).activity, 'active', 'host list reports active');
  if (DatabaseSync) {
    const setLast = (id, ts) => {
      const db = new DatabaseSync(path.join(dataDir, 'keymaker.db'));
      db.prepare('UPDATE hosts SET last_connected_at = ? WHERE id = ?').run(ts, id);
      db.close();
    };
    const nowSec = Math.floor(Date.now() / 1000);
    setLast(host1.id, nowSec - 40 * 86400);
    let hostsAct = data(await api('GET', '/hosts')).hosts;
    eq(hostsAct.find((h) => h.id === host1.id).activity, 'history', 'host idle for 40 days is history');
    eq(hostsAct.find((h) => h.id === probeHost.id).activity, 'active', 'recently probed host stays active');
    setLast(host1.id, nowSec - 5 * 86400);
    hostsAct = data(await api('GET', '/hosts')).hosts;
    eq(hostsAct.find((h) => h.id === host1.id).activity, 'active', 'host connected 5 days ago is active');
  } else {
    console.log('  (node:sqlite unavailable; skipping history activity checks)');
  }
  await new Promise((resolve) => bannerServer.close(resolve));

  // Probe state persists, failed probes disable connecting, endpoint changes reset the probe state.
  eq(probe.host.probe.status, 'ok', 'successful probe persists ok status');
  eq(probe.host.probe.banner, 'SSH-2.0-KeymakerE2E', 'probe banner persisted');
  eq(typeof probe.host.probe.latency_ms, 'number', 'probe latency persisted');
  const failedProbe = data(await api('POST', `/hosts/${probeHost.id}/test`));
  eq(failedProbe.ok, false, 'second probe fails once test server is stopped');
  eq(failedProbe.host.probe.status, 'failed', 'failed probe persisted');
  check(failedProbe.host.probe.error.length > 0, 'failed probe stores error message');
  eq(failedProbe.host.probe.at != null, true, 'failed probe timestamp stored');
  eq(failedProbe.host.activity, 'active', 'recent successful probe keeps host active even after a later failure');
  eq(errCode(await api('POST', `/hosts/${probeHost.id}/connect`, { print_only: true })), 'host_unreachable', 'connect blocked after failed probe');
  eq(errCode(await api('POST', `/hosts/${probeHost.id}/connect`, {})), 'host_unreachable', 'terminal launch blocked after failed probe');
  const moved = data(await api('PATCH', `/hosts/${probeHost.id}`, { port: 22 })).host;
  eq(moved.probe.status, 'unknown', 'changing port resets probe state');
  eq(moved.probe.at, null, 'probe timestamp cleared on endpoint change');
  eq(data(await api('POST', `/hosts/${probeHost.id}/connect`, { print_only: true })).command, 'ssh -l tester 127.0.0.1', 'connect allowed again after reset');

  // -------------------------------------------------------------------------
  step('host groups');
  eq(data(await api('GET', '/host-groups')).groups.length, 0, 'no groups initially');
  const gProd = data(await api('POST', '/host-groups', { name: '  Production  ' })).group;
  eq(gProd.name, 'Production', 'group name trimmed');
  const gStage = data(await api('POST', '/host-groups', { name: 'Staging' })).group;
  eq(errCode(await api('POST', '/host-groups', { name: 'production' })), 'group_exists', 'duplicate group name rejected');
  eq(errCode(await api('POST', '/host-groups', { name: '   ' })), 'invalid_input', 'empty group name rejected');
  let hostList = data(await api('GET', '/hosts'));
  eq(hostList.groups.length, 2, 'hosts response includes groups');
  eq(hostList.hosts.find((h) => h.id === host1.id).group_id, null, 'existing host starts ungrouped');

  const hg = data(await api('POST', '/hosts', { name: 'Grouped Web', hostname: '10.0.0.30', username: 'deploy', auth_type: 'key', key_id: key3.id, group_id: gProd.id })).host;
  eq(hg.group.name, 'Production', 'host created inside group');
  eq(errCode(await api('POST', '/hosts', { name: 'bad', hostname: 'h', username: 'u', auth_type: 'key', key_id: key3.id, group_id: 9999 })), 'not_found', 'unknown group rejected on host create');

  let h2g = data(await api('PATCH', `/hosts/${host2.id}`, { group_id: gStage.id })).host;
  eq(h2g.group_id, gStage.id, 'host added to group via PATCH');
  eq(data(await api('POST', `/hosts/${host2.id}/reveal-password`)).password, 'Db-Secret-10', 'group-only PATCH keeps password');
  h2g = data(await api('PATCH', `/hosts/${host2.id}`, { group_id: gProd.id })).host;
  eq(h2g.group.name, 'Production', 'host moved to another group');
  h2g = data(await api('PATCH', `/hosts/${host2.id}`, { group_id: null })).host;
  eq(h2g.group_id, null, 'host removed from group');

  const ren = data(await api('PATCH', `/host-groups/${gProd.id}`, { name: 'Production EU' })).group;
  eq(ren.name, 'Production EU', 'group renamed');
  hostList = data(await api('GET', '/hosts'));
  eq(hostList.hosts.find((h) => h.id === hg.id).group.name, 'Production EU', 'hosts reflect renamed group');
  eq(errCode(await api('PATCH', `/host-groups/${gStage.id}`, { name: 'production eu' })), 'group_exists', 'rename collision rejected');

  const assigned = data(await api('POST', `/host-groups/${gProd.id}/hosts`, { host_ids: [host1.id, host2.id, 999999] }));
  eq(assigned.assigned, 2, 'two hosts assigned to group');
  eq(assigned.skipped.length, 1, 'unknown host skipped on group assign');
  eq(assigned.group.host_count, 3, 'group count after batch assign');
  hostList = data(await api('GET', '/hosts'));
  eq(hostList.hosts.find((h) => h.id === host1.id).group.name, 'Production EU', 'batch assigned host is in group');

  const delG = data(await api('DELETE', `/host-groups/${gProd.id}`));
  eq(delG.moved_hosts, 3, 'hosts moved to ungrouped when group deleted');
  eq((await api('DELETE', `/host-groups/${gProd.id}`)).status, 404, 'deleting missing group -> 404');
  hostList = data(await api('GET', '/hosts'));
  eq(hostList.groups.length, 1, 'one group remains');
  eq(hostList.hosts.find((h) => h.id === hg.id).group_id, null, 'host becomes ungrouped after group delete');
  const delS = data(await api('DELETE', `/host-groups/${gStage.id}`));
  eq(delS.moved_hosts, 0, 'empty group delete moves zero hosts');

  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  step('connect: ssh command + terminal launch');
  {
    let sawConnectAudit = false;
    const c1 = data(await api('POST', `/hosts/${host1.id}/connect`, { print_only: true }));
    eq(c1.ok, true, 'print-only connect ok');
    eq(c1.command, `ssh -p 2222 -i ${path.join(sshDir, 'id_ed25519_deploy_prod')} -l deploy 10.0.0.10`, 'key host command uses port, deployed identity and -l');
    eq(c1.warnings.length, 0, 'key host connect has no warnings');
    const c2 = data(await api('POST', `/hosts/${host2.id}/connect`, { print_only: true }));
    eq(c2.command, 'ssh -l postgres 10.0.0.20', 'password host command omits default port and identity');
    eq(c2.warnings.length, 0, 'password host connect has no warnings');
    eq((await api('POST', '/hosts/999999/connect', { print_only: true })).status, 404, 'connect unknown host -> 404');
    if (process.platform === 'darwin') {
      const launched = data(await api('POST', `/hosts/${host1.id}/connect`, {}));
      eq(launched.ok, true, 'terminal launch ok');
      eq(launched.method, 'terminal', 'launch method terminal');
      eq(launched.terminal, 'Terminal', 'default macOS terminal app');
      const args = fs.readFileSync(fakeOpenRecord, 'utf8').trim().split('\n');
      eq(args[0], '-a', 'open receives -a');
      eq(args[1], 'Terminal', 'open targets Terminal');
      check(args[2].includes(`${path.sep}launch${path.sep}connect-`) && args[2].endsWith('.command'), 'open receives generated .command script');
      const script = fs.readFileSync(args[2], 'utf8');
      check(script.startsWith('#!/bin/sh'), 'launch script shebang');
      check(script.includes(' -l -c '), 'launch script runs default login shell');
      check(script.includes(c1.command), 'launch script embeds ssh command');
      eq(fs.statSync(args[2]).mode & 0o777, 0o700, 'launch script mode 0700');
      sawConnectAudit = true;
    }
    // Make audit verification aware of host.connect only when the real launcher ran.
    globalThis.__sawConnectAudit = sawConnectAudit;
  }

  // -------------------------------------------------------------------------
  step('host jump role & relations');
  {
    const gBastion = data(await api('POST', '/host-groups', { name: '堡垒组' })).group;
    const mkJumpHost = async (name, hostname, port, username, groupId = null) =>
      data(await api('POST', '/hosts', { name, hostname, port, username, auth_type: 'key', key_id: key3.id, group_id: groupId })).host;
    const jumpA = await mkJumpHost('jump-a', '10.5.0.1', 22, 'ops', gBastion.id);
    const jumpB = await mkJumpHost('jump-b', '10.5.0.2', 2222, 'ops', gBastion.id);
    const bastionNext = await mkJumpHost('bastion-next', '10.5.0.3', 22, 'jump');
    const targetDirect = await mkJumpHost('target-direct', '10.8.0.1', 22, 'deploy');

    eq(errCode(await api('PATCH', `/hosts/${bastionNext.id}`, { jump_host_id: jumpA.id })), 'invalid_jump', 'cannot route via a host without the jump role');
    const roleA = data(await api('PATCH', `/hosts/${jumpA.id}`, { is_jump: true })).host;
    eq(roleA.is_jump, true, 'jump-a gains jump role');
    eq(roleA.uses_jump, false, 'jump host without parent is direct itself');
    await api('PATCH', `/hosts/${jumpB.id}`, { is_jump: true });
    // Enable role and parent in one update.
    let nextHost = data(await api('PATCH', `/hosts/${bastionNext.id}`, { is_jump: true, jump_host_id: jumpA.id })).host;
    eq(nextHost.is_jump, true, 'bastion-next has jump role');
    eq(nextHost.uses_jump, true, 'bastion-next routes via jump-a');
    eq(nextHost.jump_host.name, 'jump-a', 'direct jump host summary');
    eq(nextHost.jump_chain.length, 1, 'single-level chain');
    eq(nextHost.jump_spec, 'ops@10.5.0.1', 'single-level jump spec');

    // target host (host1) -> bastion-next -> jump-a : two levels derived from host relations.
    let web = data(await api('PATCH', `/hosts/${host1.id}`, { jump_host_id: bastionNext.id })).host;
    eq(web.uses_jump, true, 'target host uses jump chain');
    eq(web.jump_chain.length, 2, 'two-level chain resolved');
    eq(web.jump_chain[0].name, 'bastion-next', 'chain order: nearest jump first');
    eq(web.jump_chain[1].name, 'jump-a', 'chain order: upstream jump second');
    eq(web.jump_spec, 'jump@10.5.0.3,ops@10.5.0.1', 'multi-level jump spec');
    let hostList = data(await api('GET', '/hosts')).hosts;
    eq(hostList.find((h) => h.id === host1.id).uses_jump, true, 'host list shows uses_jump for target host');
    eq(hostList.find((h) => h.id === host2.id).uses_jump, false, 'direct host uses_jump false');
    eq(hostList.find((h) => h.id === bastionNext.id).jump_dependent_count, 1, 'jump host dependent count');
    eq(hostList.find((h) => h.id === jumpA.id).jump_dependent_count, 1, 'upstream jump host dependent count');

    const depFile = path.join(sshDir, 'id_ed25519_deploy_prod');
    const cj = data(await api('POST', `/hosts/${host1.id}/connect`, { print_only: true }));
    eq(cj.command, `ssh -J jump@10.5.0.3,ops@10.5.0.1 -p 2222 -i ${depFile} -l deploy 10.0.0.10`, 'connect command uses multi-level -J from host relations');
    eq(cj.jump.spec, 'jump@10.5.0.3,ops@10.5.0.1', 'connect response jump spec');
    eq(cj.jump.chain.length, 2, 'connect response jump chain');
    check(cj.warnings.some((w) => w.includes('ssh-agent')), 'connect warns about jump hop authentication via -J');
    const cd = data(await api('POST', `/hosts/${host2.id}/connect`, { print_only: true }));
    check(!cd.command.includes(' -J '), 'direct host command has no -J');

    // cycles & role guards
    eq(errCode(await api('PATCH', `/hosts/${host1.id}`, { jump_host_id: host1.id })), 'jump_cycle', 'self jump rejected');
    await api('PATCH', `/hosts/${jumpA.id}`, { is_jump: true });
    eq(errCode(await api('PATCH', `/hosts/${jumpA.id}`, { jump_host_id: bastionNext.id })), 'jump_cycle', 'two-host cycle rejected');
    eq(errCode(await api('PATCH', `/hosts/${jumpA.id}`, { jump_host_id: host1.id })), 'invalid_jump', 'non-jump host rejected as parent (role checked before cycle)');
    eq(errCode(await api('PATCH', `/hosts/${bastionNext.id}`, { is_jump: false })), 'jump_in_use', 'cannot remove jump role while hosts depend on it');
    eq(errCode(await api('PATCH', `/hosts/${jumpA.id}`, { is_jump: false })), 'jump_in_use', 'cannot remove upstream jump role while in use');

    // bulk apply a jump host to a host group (skip self / cycles)
    const gApplied = data(await api('POST', `/host-groups/${gBastion.id}/jump-host`, { jump_host_id: bastionNext.id }));
    eq(gApplied.assigned, 1, 'group jump applied to one member');
    eq(gApplied.skipped.length, 1, 'group jump skipped one member');
    eq(gApplied.skipped[0].code, 'jump_cycle', 'group jump skips the upstream jump host to avoid a cycle');
    const jumpBAfter = data(await api('GET', `/hosts/${jumpB.id}`));
    eq(jumpBAfter.uses_jump, true, 'group member now uses jump chain');
    eq(jumpBAfter.jump_chain.length, 2, 'group member chain has two levels');
    eq(jumpBAfter.jump_spec, 'jump@10.5.0.3,ops@10.5.0.1', 'group member jump spec');
    const gCleared = data(await api('POST', `/host-groups/${gBastion.id}/jump-host`, { jump_host_id: null }));
    eq(gCleared.assigned, 1, 'group jump cleared for members that had one');
    eq(data(await api('GET', `/hosts/${jumpB.id}`)).uses_jump, false, 'group member becomes direct after clearing');
    eq(errCode(await api('POST', `/host-groups/${gBastion.id}/jump-host`, { jump_host_id: targetDirect.id })), 'invalid_jump', 'group jump rejects a non-jump host');
    eq(errCode(await api('POST', `/host-groups/${gBastion.id}/jump-host`, { jump_host_id: 999999 })), 'not_found', 'group jump rejects unknown host');

    // deleting a jump host turns its dependents direct, while downstream chains shorten automatically
    await api('DELETE', `/hosts/${jumpA.id}`);
    nextHost = data(await api('GET', `/hosts/${bastionNext.id}`));
    eq(nextHost.jump_host_id, null, 'deleted parent clears jump_host_id');
    eq(nextHost.uses_jump, false, 'host becomes direct after its jump host is deleted');
    web = data(await api('GET', `/hosts/${host1.id}`));
    eq(web.uses_jump, true, 'downstream host still uses remaining jump host');
    eq(web.jump_chain.length, 1, 'downstream chain shortened after upstream deletion');
    eq(web.jump_spec, 'jump@10.5.0.3', 'downstream jump spec shortened');
    await api('DELETE', `/hosts/${bastionNext.id}`);
    web = data(await api('GET', `/hosts/${host1.id}`));
    eq(web.jump_host_id, null, 'deleting last jump host makes target direct');
    eq(web.uses_jump, false, 'target no longer uses jump');
    const cwAfter = data(await api('POST', `/hosts/${host1.id}/connect`, { print_only: true }));
    check(!cwAfter.command.includes(' -J '), 'connect command has no -J after jump hosts removed');
  }

  // -------------------------------------------------------------------------
  step('export updates ~/.ssh/config');
  {
    const cfgKey = data(await api('POST', '/keys', { name: 'cfg-key', type: 'ed25519' })).key;
    const cfgWeb = data(await api('POST', '/hosts', { name: 'cfg-web', hostname: '10.20.0.1', username: 'deploy', auth_type: 'key', key_id: cfgKey.id })).host;
    const cfgDb = data(await api('POST', '/hosts', { name: 'cfg-db', hostname: '10.20.0.2', port: 2222, username: 'dba', auth_type: 'key', key_id: cfgKey.id })).host;
    eq(cfgWeb.key_id, cfgKey.id, 'config test host bound');
    const cfgConfigPath = path.join(sshDir, 'config');
    fs.writeFileSync(
      cfgConfigPath,
      ['# existing config', 'Host cfg-web', '    HostName 10.20.0.1', '    User deploy', '    IdentityFile /tmp/id_old_cfg', '', 'Host other', '    HostName 10.20.0.9', '    User nobody', ''].join('\n'),
    );
    const exportedCfg = data(await api('POST', `/keys/${cfgKey.id}/export`, { filename: 'id_cfg_e2e' }));
    const cfgDepPath = exportedCfg.deployment.path;
    eq(exportedCfg.config.updated, true, 'export updates ~/.ssh/config');
    eq(exportedCfg.config.path, cfgConfigPath, 'config result reports path');
    eq(exportedCfg.config.entries.length, 2, 'config entries cover both bound hosts');
    eq(exportedCfg.config.entries.find((e) => e.alias === 'cfg-web').action, 'updated', 'existing Host block matched and updated');
    eq(exportedCfg.config.entries.find((e) => e.alias === 'cfg-db').action, 'added', 'new Host block added');
    let cfgText = fs.readFileSync(cfgConfigPath, 'utf8');
    check(cfgText.startsWith('# existing config\nHost cfg-web\n    IdentityFile ' + cfgDepPath + '\n    HostName 10.20.0.1\n    User deploy\n    IdentityFile /tmp/id_old_cfg\n'), 'existing Host block preserved with new IdentityFile first');
    check(cfgText.includes('Host other\n    HostName 10.20.0.9\n    User nobody\n'), 'unrelated Host block untouched');
    check(cfgText.includes('Host cfg-db\n    HostName 10.20.0.2\n    User dba\n    Port 2222\n    IdentityFile ' + cfgDepPath + '\n'), 'new Host block written with HostName/User/Port/IdentityFile');
    check((fs.statSync(cfgConfigPath).mode & 0o022) === 0, 'config file not group/world writable');

    const exportedAgain = data(await api('POST', `/keys/${cfgKey.id}/export`, { filename: 'id_cfg_e2e', overwrite: true }));
    eq(exportedAgain.config.updated, false, 're-export with same path leaves config unchanged');
    check(exportedAgain.config.entries.every((e) => e.action === 'unchanged'), 're-export entries unchanged');
    eq(fs.readFileSync(cfgConfigPath, 'utf8'), cfgText, 'config content identical after re-export');

    const cfgApp = data(await api('POST', '/hosts', { name: 'cfg-app', hostname: '10.20.0.3', username: 'app', auth_type: 'key', key_id: cfgKey.id })).host;
    eq(cfgApp.key_id, cfgKey.id, 'config sync host bound');
    const depBefore = fs.readFileSync(cfgDepPath);
    const synced = data(await api('POST', `/keys/${cfgKey.id}/export`, { config_only: true }));
    eq(synced.config.updated, true, 'config_only sync adds newly bound host');
    eq(synced.config.entries.length, 3, 'config_only covers all bound hosts');
    eq(synced.config.entries.find((e) => e.alias === 'cfg-app').action, 'added', 'config_only adds new Host block');
    check(fs.readFileSync(cfgDepPath).equals(depBefore), 'config_only does not rewrite key files');
    cfgText = fs.readFileSync(cfgConfigPath, 'utf8');
    check(cfgText.includes('Host cfg-app\n    HostName 10.20.0.3\n    User app\n    IdentityFile ' + cfgDepPath + '\n'), 'config_only wrote new Host block');
    const syncedAgain = data(await api('POST', `/keys/${cfgKey.id}/export`, { config_only: true }));
    eq(syncedAgain.config.updated, false, 'second config_only is a no-op');
    eq(errCode(await api('POST', `/keys/${data(await api('POST', '/keys', { name: 'cfg-unexported', type: 'ed25519' })).key.id}/export`, { config_only: true })), 'not_exported', 'config_only requires an existing untouched deployment');

    // Symlinked config is skipped with a warning instead of being written through.
    const cfgSymKey = data(await api('POST', '/keys', { name: 'cfg-sym', type: 'ed25519' })).key;
    data(await api('POST', '/hosts', { name: 'cfg-sym-host', hostname: '10.20.0.4', username: 'sym', auth_type: 'key', key_id: cfgSymKey.id }));
    const realCfg = path.join(tmp, 'real-ssh-config');
    fs.writeFileSync(realCfg, 'REAL CONFIG\n');
    fs.unlinkSync(cfgConfigPath);
    fs.symlinkSync(realCfg, cfgConfigPath);
    const symExport = data(await api('POST', `/keys/${cfgSymKey.id}/export`, { filename: 'id_cfg_sym' }));
    eq(symExport.config.updated, false, 'symlinked config is not modified');
    check(symExport.config.warnings.some((w) => w.includes('符号链接')), 'symlinked config produces warning');
    eq(fs.readFileSync(realCfg, 'utf8'), 'REAL CONFIG\n', 'symlink target untouched');
    check(fs.lstatSync(cfgConfigPath).isSymbolicLink(), 'config remains a symlink');
    fs.unlinkSync(cfgConfigPath);
    fs.writeFileSync(cfgConfigPath, cfgText);
  }

  // -------------------------------------------------------------------------
  step('ephemeral key auto-expiry');
  const eph = data(await api('POST', '/keys', { name: 'tmp-ci', type: 'ed25519', expires_in_seconds: 2, generate_passphrase: true })).key;
  eq(eph.is_ephemeral, true, 'ephemeral flag set');
  const ephExport = data(await api('POST', `/keys/${eph.id}/export`, { filename: 'id_tmp_ci' }));
  check(fs.existsSync(ephExport.deployment.path), 'ephemeral key exported');
  let ephState = null;
  const deadline = Date.now() + 6000;
  while (Date.now() < deadline) {
    ephState = data(await api('GET', `/keys/${eph.id}`));
    if (ephState.status === 'expired') break;
    await sleep(200);
  }
  eq(ephState.status, 'expired', 'ephemeral key auto-expired');
  eq(ephState.deployments.length, 0, 'expired key deployments cleared');
  check(!fs.existsSync(ephExport.deployment.path) && !fs.existsSync(ephExport.deployment.public_path), 'expired key files removed');
  eq((await api('POST', `/keys/${eph.id}/export`, {})).status, 409, 'expired key cannot be exported');

  // -------------------------------------------------------------------------
  step('ssh scan + import');
  if (HAS_SSH_KEYGEN) {
    const extEd = path.join(sshDir, 'id_ext_ed25519');
    const extEc = path.join(sshDir, 'id_ext_ecdsa');
    sshKeygenGenerate(extEd, ['-t', 'ed25519', '-N', '', '-C', 'ext-ed@e2e']);
    sshKeygenGenerate(extEc, ['-t', 'ecdsa', '-b', '256', '-N', 'ext-pass-1', '-C', 'ext-ec@e2e']);
    fs.writeFileSync(path.join(sshDir, 'config'), 'Host *\n  ServerAliveInterval 60\n');
    const scan = data(await api('GET', '/ssh/scan'));
    const pending = scan.candidates.filter((c) => !c.imported);
    eq(pending.length, 2, 'scan finds two unimported keys');
    const ecCand = scan.candidates.find((c) => c.filename === 'id_ext_ecdsa');
    eq(ecCand.encrypted, true, 'scan reports encrypted key');
    eq(ecCand.comment, 'ext-ec@e2e', 'scan reads comment from .pub');
    check(!scan.candidates.some((c) => c.filename === 'config'), 'scan ignores non-key files');
    check(scan.candidates.some((c) => c.filename === 'id_ed25519_deploy_prod' && c.imported), 'scan marks managed keys as imported');

    const bad = data(await api('POST', '/ssh/import', { paths: [ecCand.path], passphrases: { [ecCand.path]: 'wrong' } }));
    eq(bad.imported.length, 0, 'wrong passphrase import rejected');
    eq(bad.skipped[0].code, 'bad_passphrase', 'wrong passphrase skip code');
    const good = data(await api('POST', '/ssh/import', { paths: [ecCand.path], passphrases: { [ecCand.path]: 'ext-pass-1' } }));
    eq(good.imported.length, 1, 'encrypted key imported with passphrase');
    eq(good.imported[0].passphrase_known, true, 'imported passphrase stored');
    eq(good.imported[0].comment, 'ext-ec@e2e', 'imported comment from key');
    eq(data(await api('POST', `/keys/${good.imported[0].id}/reveal-passphrase`)).passphrase, 'ext-pass-1', 'imported passphrase reveal');

    const allRest = data(await api('POST', '/ssh/import', { paths: pending.filter((c) => c.filename !== 'id_ext_ecdsa').map((c) => c.path), names: { [extEd]: 'My Laptop Key' } }));
    eq(allRest.imported.length, 1, 'unencrypted key imported');
    eq(allRest.imported[0].name, 'My Laptop Key', 'custom import name applied');
    eq(allRest.imported[0].has_passphrase, false, 'unencrypted import has no passphrase');
    const dup = data(await api('POST', '/ssh/import', { paths: [extEd] }));
    eq(dup.skipped[0].code, 'already_imported', 'duplicate import skipped');
    const scan2 = data(await api('GET', '/ssh/scan'));
    eq(scan2.candidates.filter((c) => !c.imported).length, 0, 'no unimported candidates remain');
  } else {
    console.log('  (ssh-keygen not available; skipping external key scan/import checks)');
  }

  // -------------------------------------------------------------------------
  step('hosts import from ~/.ssh (config + Include + known_hosts)');
  {
    const deployed_key_file = path.join(sshDir, 'id_ed25519_deploy_prod');
    fs.mkdirSync(path.join(sshDir, 'conf.d'), { recursive: true });
    fs.writeFileSync(
      path.join(sshDir, 'config'),
      [
        'Host ext-web',
        '    HostName 10.9.0.5',
        '    User deploy',
        '    Port 2200',
        `    IdentityFile ${deployed_key_file}`,
        'Host *.skip',
        '    User nobody',
        'Include conf.d/*',
        '',
      ].join('\n'),
    );
    fs.writeFileSync(
      path.join(sshDir, 'conf.d', 'extra.conf'),
      ['Host ext-staging', '    HostName stg.example.com', '    User deploy', `    IdentityFile ${deployed_key_file}`, ''].join('\n'),
    );
    fs.writeFileSync(
      path.join(sshDir, 'known_hosts'),
      [
        'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl',
        '[10.9.0.5]:2200 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl',
        '|1|hashed=|value= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl',
        '',
      ].join('\n'),
    );
    const hostScan = data(await api('GET', '/ssh/hosts/scan'));
    eq(hostScan.config_exists, true, 'config exists');
    eq(hostScan.known_hosts_exists, true, 'known_hosts exists');
    eq(hostScan.candidates.length, 3, 'host scan candidates (config + include + known_hosts, wildcard/hashed/covered ignored)');
    const web = hostScan.candidates.find((c) => c.alias === 'ext-web');
    eq(web.hostname, '10.9.0.5', 'config HostName parsed');
    eq(web.port, 2200, 'config Port parsed');
    eq(web.username, 'deploy', 'config User parsed');
    eq(web.key_action, 'bound', 'IdentityFile matched an existing vault key');
    eq(web.key_id, key3.id, 'IdentityFile bound to the rotated key');
    eq(hostScan.candidates.find((c) => c.alias === 'ext-staging').hostname, 'stg.example.com', 'Include followed');
    const gh = hostScan.candidates.find((c) => c.alias === 'github.com');
    eq(gh.source, 'known_hosts', 'known_hosts candidate source');
    eq(gh.key_action, 'none', 'known_hosts candidate has no key');
    check(!hostScan.candidates.some((c) => c.alias === '*.skip'), 'wildcard Host ignored');

    const hostCountBefore = data(await api('GET', '/hosts')).hosts.length;
    const imp = data(
      await api('POST', '/ssh/hosts/import', {
        items: [
          { source: 'config', alias: 'ext-web' },
          { source: 'config', alias: 'ext-staging' },
          { source: 'known_hosts', alias: 'github.com' },
        ],
        import_keys: true,
      }),
    );
    eq(imp.imported.length, 3, 'three hosts imported');
    eq(imp.skipped.length, 0, 'no host import skips');
    const importedWeb = imp.imported.find((h) => h.name === 'ext-web');
    eq(importedWeb.hostname, '10.9.0.5', 'imported host hostname');
    eq(importedWeb.port, 2200, 'imported host port');
    eq(importedWeb.username, 'deploy', 'imported host username');
    eq(importedWeb.key_id, key3.id, 'imported host bound to matched key');
    const importedStaging = imp.imported.find((h) => h.name === 'ext-staging');
    eq(importedStaging.key_id, key3.id, 'included host bound to matched key');
    const importedGh = imp.imported.find((h) => h.name === 'github.com');
    eq(importedGh.key_id, null, 'known_hosts host imported without key');
    eq(importedGh.hostname, 'github.com', 'known_hosts host hostname');
    eq(data(await api('GET', '/hosts')).hosts.length, hostCountBefore + 3, 'host list grew by three');

    const again = data(
      await api('POST', '/ssh/hosts/import', {
        items: [
          { source: 'config', alias: 'ext-web' },
          { source: 'config', alias: 'does-not-exist' },
        ],
      }),
    );
    eq(again.imported.length, 0, 're-import adds nothing');
    eq(again.skipped[0].code, 'already_imported', 'duplicate host import skipped');
    eq(again.skipped[1].code, 'not_found', 'unknown host alias skipped');

    const rescan = data(await api('GET', '/ssh/hosts/scan'));
    eq(rescan.counts.imported, 3, 'rescan marks all imported');
    eq(rescan.counts.importable, 0, 'nothing left to import');
  }

  // -------------------------------------------------------------------------
  step('master password change re-encrypts secrets');
  eq((await api('POST', '/vault/change-password', { current_password: 'wrong', new_password: 'e2e-master-pass-2' })).status, 401, 'wrong current master rejected');
  eq(errCode(await api('POST', '/vault/change-password', { current_password: MASTER1, new_password: 'short' })), 'invalid_input', 'short new master rejected');
  data(await api('POST', '/vault/change-password', { current_password: MASTER1, new_password: 'e2e-master-pass-2' }));
  data(await api('POST', '/vault/lock'));
  eq((await api('POST', '/vault/unlock', { password: MASTER1 })).status, 401, 'old master no longer works');
  data(await api('POST', '/vault/unlock', { password: 'e2e-master-pass-2' }));
  eq(data(await api('POST', `/keys/${key3.id}/reveal-passphrase`)).passphrase, pass3, 'key passphrase survives master change');
  eq(data(await api('POST', `/hosts/${host2.id}/reveal-password`)).password, 'Db-Secret-10', 'host password survives master change');
  const reExport = data(await api('POST', `/keys/${key3.id}/export`, { filename: 'id_ed25519_deploy_prod', overwrite: true }));
  eq(reExport.deployment.state, 'ok', 'key export works after master change');


  // -------------------------------------------------------------------------
  step('built-in SSH client (terminal + sftp/scp)');
  sshdFixture = await startSshd(path.join(tmp, 'sshd'));
  if (!sshdFixture) {
    console.log('  (sshd unavailable, skipping built-in SSH client checks)');
  } else {
    sshdFixtureRan = true;
    const sshKey = data(await api('POST', '/keys', { name: 'e2e-ssh-key', type: 'ed25519' })).key;
    fs.writeFileSync(sshdFixture.authorized, sshKey.public_key + '\n', { mode: 0o600 });
    const sshHost = data(
      await api('POST', '/hosts', {
        name: 'sshd-local',
        hostname: '127.0.0.1',
        port: sshdFixture.port,
        username: sshdFixture.username,
        auth_type: 'key',
        key_id: sshKey.id,
      }),
    ).host;

    async function sseRun(sessionId, inputText, timeoutMs = 12000) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), timeoutMs);
      try {
        const res = await fetch(`${base}/api/ssh/sessions/${sessionId}/stream`, {
          headers: { 'X-Keymaker-Token': token, Accept: 'text/event-stream' },
          signal: ctrl.signal,
        });
        if (!res.ok) return { status: res.status, output: '', exit: null, error: await res.text() };
        const reader = res.body.getReader();
        const sendRes = await api('POST', `/ssh/sessions/${sessionId}/input`, {
          data: Buffer.from(inputText, 'utf8').toString('base64'),
        });
        let output = '';
        let exit = null;
        let buf = '';
        const decoder = new TextDecoder();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          for (;;) {
            const idx = buf.indexOf('\n\n');
            if (idx < 0) break;
            const frame = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            if (!frame.startsWith('data: ')) continue;
            const ev = JSON.parse(frame.slice(6));
            if (ev.type === 'output') output += Buffer.from(ev.data, 'base64').toString('utf8');
            else if (ev.type === 'exit') exit = ev;
          }
        }
        return { status: res.status, output, exit, sendStatus: sendRes.status };
      } catch (e) {
        return { status: 0, output: '', exit: null, error: String(e) };
      } finally {
        clearTimeout(timer);
      }
    }

    const sessA = data(await api('POST', '/ssh/sessions', { host_id: sshHost.id, cols: 100, rows: 30 }));
    const sessB = data(await api('POST', '/ssh/sessions', { host_id: sshHost.id }));
    check(/^s[0-9a-f]+$/.test(sessA.id), 'session id generated');
    eq(sessA.status, 'connected', 'session A connected');
    eq(sessA.host_name, 'sshd-local', 'session reports host name');
    eq(sessA.host_id, sshHost.id, 'session reports host id');
    const sessionsList = data(await api('GET', '/ssh/sessions')).sessions;
    check(sessionsList.some((s) => s.id === sessA.id) && sessionsList.some((s) => s.id === sessB.id), 'session list includes both tabs');

    eq((await api('POST', `/ssh/sessions/${sessA.id}/resize`, { cols: 120, rows: 40 })).status, 200, 'resize accepted');
    eq(errCode(await api('POST', `/ssh/sessions/${sessA.id}/input`, { data: '!!!not-base64!!!' })), 'invalid_input', 'invalid base64 input rejected');
    eq((await api('GET', '/ssh/sessions/s_missing')).status, 404, 'unknown session is 404');

    const runA = await sseRun(sessA.id, 'echo E2E_MARK_$((6*7)); echo E2E_TAB_A; exit\n');
    eq(runA.status, 200, 'SSE stream opened');
    check(runA.output.includes('E2E_MARK_42'), 'terminal command output streamed over SSE');
    check(runA.output.includes('E2E_TAB_A'), 'terminal output includes second marker');
    check(runA.exit && runA.exit.code === 0, 'terminal exit event carries exit code 0');
    eq(runA.sendStatus, 200, 'terminal input accepted');

    const runB = await sseRun(sessB.id, 'echo E2E_TAB_B; exit\n');
    check(runB.output.includes('E2E_TAB_B'), 'second concurrent session receives its own output');
    check(!runB.output.includes('E2E_TAB_A'), 'sessions do not cross-stream output');

    const infoA = data(await api('GET', `/ssh/sessions/${sessA.id}`));
    eq(infoA.status, 'closed', 'session closes after remote shell exits');
    eq(infoA.exit_code, 0, 'session records exit code');

    // known_hosts TOFU
    const knownPath = path.join(sshDir, 'known_hosts');
    check(fs.existsSync(knownPath), 'known_hosts written on first connect');
    const knownText = fs.readFileSync(knownPath, 'utf8');
    const hostspec = `[127.0.0.1]:${sshdFixture.port}`;
    check(knownText.includes(`${hostspec} ssh-ed25519 `), 'known_hosts contains the session host key');
    check((fs.statSync(knownPath).mode & 0o022) === 0, 'known_hosts is not group/world writable');
    eq(knownText.split(hostspec).length - 1, 1, 'known_hosts has exactly one entry for the host');

    // host key mismatch is rejected
    const otherKey = path.join(tmp, 'other-hostkey');
    sshKeygenGenerate(otherKey, ['-t', 'ed25519', '-N', '']);
    const otherPub = fs.readFileSync(`${otherKey}.pub`, 'utf8').trim().split(/\s+/);
    const originalKnown = knownText;
    fs.writeFileSync(knownPath, `${hostspec} ${otherPub[0]} ${otherPub[1]}\n`, { mode: 0o600 });
    const mismatch = await api('POST', '/ssh/sessions', { host_id: sshHost.id });
    eq(mismatch.status, 409, 'host key mismatch returns 409');
    eq(errCode(mismatch), 'host_key_mismatch', 'host key mismatch error code');
    fs.writeFileSync(knownPath, originalKnown, { mode: 0o600 });

    data(await api('DELETE', `/ssh/sessions/${sessA.id}`));
    data(await api('DELETE', `/ssh/sessions/${sessB.id}`));
    eq((await api('GET', `/ssh/sessions/${sessA.id}`)).status, 404, 'closed tab session removed');

    // ---- SFTP browsing + SCP batch transfers ----
    const remoteRoot = path.join(tmp, 'remote-root');
    const localRoot = path.join(tmp, 'local-root');
    fs.mkdirSync(remoteRoot, { recursive: true });
    fs.mkdirSync(path.join(localRoot, 'tree', 'nested'), { recursive: true });
    fs.writeFileSync(path.join(localRoot, 'a.txt'), 'e2e-alpha-content\n');
    fs.writeFileSync(path.join(localRoot, 'tree', 'nested', 'b.bin'), crypto.randomBytes(70 * 1024));
    fs.writeFileSync(path.join(localRoot, 'tree', 'empty.txt'), '');

    const sessT = data(await api('POST', '/ssh/sessions', { host_id: sshHost.id }));
    const homeListing = data(await api('GET', `/ssh/sessions/${sessT.id}/files`));
    check(typeof homeListing.home === 'string' && homeListing.home.startsWith('/'), 'remote listing resolves home directory');
    check(Array.isArray(homeListing.entries), 'remote listing returns entries');

    const mk = data(await api('POST', `/ssh/sessions/${sessT.id}/files/mkdir`, { path: path.join(remoteRoot, 'newdir') }));
    eq(mk.created, true, 'remote mkdir succeeds');
    check(fs.statSync(path.join(remoteRoot, 'newdir')).isDirectory(), 'remote directory exists');
    eq(errCode(await api('POST', `/ssh/sessions/${sessT.id}/files/mkdir`, { path: path.join(remoteRoot, 'newdir') })), 'remote_path_exists', 'duplicate mkdir rejected');
    const listing = data(await api('GET', `/ssh/sessions/${sessT.id}/files?path=${encodeURIComponent(remoteRoot)}`));
    eq(listing.path, remoteRoot, 'listing reports normalized path');
    check(listing.entries.some((e) => e.name === 'newdir' && e.type === 'dir'), 'listing includes created directory');

    async function waitJob(sessionId, jobId, timeoutMs = 15000) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        const jobs = data(await api('GET', `/ssh/sessions/${sessionId}/transfers`)).jobs;
        const job = jobs.find((j) => j.id === jobId);
        if (job && job.status !== 'running' && job.status !== 'queued') return job;
        await sleep(50);
      }
      return null;
    }

    const upJob = data(
      await api('POST', `/ssh/sessions/${sessT.id}/transfers/upload`, {
        remote_dir: remoteRoot,
        items: [{ local_path: path.join(localRoot, 'a.txt') }, { local_path: path.join(localRoot, 'tree') }],
      }),
    );
    eq(upJob.direction, 'upload', 'upload job direction');
    const upDone = await waitJob(sessT.id, upJob.id);
    check(Boolean(upDone), 'upload job finished');
    if (upDone) {
      eq(upDone.status, 'done', 'batch upload job completed');
      eq(upDone.items.length, 3, 'batch upload expanded directory into files');
    }
    eq(fs.readFileSync(path.join(remoteRoot, 'a.txt'), 'utf8'), 'e2e-alpha-content\n', 'uploaded file content matches');
    check(
      fs.readFileSync(path.join(remoteRoot, 'tree', 'nested', 'b.bin')).equals(fs.readFileSync(path.join(localRoot, 'tree', 'nested', 'b.bin'))),
      'uploaded nested binary matches',
    );

    // Browser-staged upload (drag & drop path)
    const droppedText = 'dropped file via staging\n';
    const uploadRes = await fetch(`${base}/api/ssh/uploads`, {
      method: 'POST',
      headers: {
        'X-Keymaker-Token': token,
        'X-Keymaker-Filename': encodeURIComponent('拖放 文件.txt'),
        'Content-Type': 'application/octet-stream',
      },
      body: droppedText,
    });
    const uploadJson = await uploadRes.json();
    eq(uploadRes.status, 200, 'staged upload accepted');
    check(uploadJson.ok === true, 'staged upload envelope ok');
    const staged = uploadJson.data;
    eq(staged.name, '拖放 文件.txt', 'staged upload keeps decoded filename');
    eq(staged.size, Buffer.byteLength(droppedText), 'staged upload reports size');
    const dropJob = data(
      await api('POST', `/ssh/sessions/${sessT.id}/transfers/upload`, {
        remote_dir: remoteRoot,
        items: [{ upload_id: staged.upload_id, name: 'sub/拖放 文件.txt' }],
      }),
    );
    const dropDone = await waitJob(sessT.id, dropJob.id);
    check(Boolean(dropDone) && dropDone.status === 'done', 'dropped-file upload job completed');
    eq(fs.readFileSync(path.join(remoteRoot, 'sub', '拖放 文件.txt'), 'utf8'), droppedText, 'dropped-file content matches');

    // Download (single file + directory tree)
    const dlDir = path.join(tmp, 'downloads-root');
    fs.mkdirSync(dlDir, { recursive: true });
    const downJob = data(
      await api('POST', `/ssh/sessions/${sessT.id}/transfers/download`, {
        local_dir: dlDir,
        items: [{ remote_path: path.join(remoteRoot, 'a.txt') }, { remote_path: path.join(remoteRoot, 'tree') }],
      }),
    );
    const downDone = await waitJob(sessT.id, downJob.id);
    check(Boolean(downDone), 'download job finished');
    if (downDone) {
      eq(downDone.status, 'done', 'batch download job completed');
      eq(downDone.items.length, 3, 'batch download expanded directory into files');
    }
    eq(fs.readFileSync(path.join(dlDir, 'a.txt'), 'utf8'), 'e2e-alpha-content\n', 'downloaded file content matches');
    check(
      fs.readFileSync(path.join(dlDir, 'tree', 'nested', 'b.bin')).equals(fs.readFileSync(path.join(localRoot, 'tree', 'nested', 'b.bin'))),
      'downloaded nested binary matches',
    );

    // Validation errors
    eq(errCode(await api('POST', `/ssh/sessions/${sessT.id}/transfers/upload`, { remote_dir: remoteRoot, items: [{ local_path: path.join(localRoot, 'missing.txt') }] })), 'local_path_error', 'missing local upload path rejected');
    eq(errCode(await api('POST', `/ssh/sessions/${sessT.id}/transfers/download`, { local_dir: dlDir, items: [{ remote_path: path.join(remoteRoot, 'missing.bin') }] })), 'remote_path_error', 'missing remote download path rejected');
    const travUpload = await fetch(`${base}/api/ssh/uploads`, {
      method: 'POST',
      headers: { 'X-Keymaker-Token': token, 'X-Keymaker-Filename': 'trav.txt', 'Content-Type': 'application/octet-stream' },
      body: 'x',
    });
    const travStaged = (await travUpload.json()).data;
    eq(errCode(await api('POST', `/ssh/sessions/${sessT.id}/transfers/upload`, { remote_dir: remoteRoot, items: [{ upload_id: travStaged.upload_id, name: '../escape.txt' }] })), 'invalid_input', 'path traversal upload name rejected');

    // Local browsing
    const localList = data(await api('GET', `/ssh/local/files?path=${encodeURIComponent(localRoot)}`));
    eq(localList.path, localRoot, 'local listing path');
    eq(localList.entries[0].name, 'tree', 'local listing sorts directories first');
    eq(localList.entries[0].type, 'dir', 'local listing marks directories');
    const localHome = data(await api('GET', '/ssh/local/files'));
    check(typeof localHome.home === 'string' && localHome.home.startsWith('/'), 'local listing resolves home');
    check(typeof localHome.downloads === 'string' && localHome.downloads.startsWith('/'), 'local listing resolves downloads dir');

    data(await api('DELETE', `/ssh/sessions/${sessT.id}`));
    eq(errCode(await api('GET', `/ssh/sessions/${sessT.id}/files`)), 'session_not_found', 'files endpoint fails after session closed');

    // ---- guard rails ----
    const closedPort = await freePort();
    const badHost = data(
      await api('POST', '/hosts', {
        name: 'unreachable-host',
        hostname: '127.0.0.1',
        port: closedPort,
        username: sshdFixture.username,
        auth_type: 'key',
        key_id: sshKey.id,
      }),
    ).host;
    const probe = data(await api('POST', `/hosts/${badHost.id}/test`, {}));
    eq(probe.ok, false, 'probe fails for unreachable host');
    const unreachable = await api('POST', '/ssh/sessions', { host_id: badHost.id });
    eq(unreachable.status, 409, 'probe-failed host blocks built-in sessions');
    eq(errCode(unreachable), 'host_unreachable', 'probe-failed host error code');

    const jumpHost = data(
      await api('POST', '/hosts', {
        name: 'jump-role-e2e',
        hostname: '127.0.0.1',
        port: sshdFixture.port,
        username: sshdFixture.username,
        auth_type: 'key',
        key_id: sshKey.id,
        is_jump: true,
      }),
    ).host;
    const behindJump = data(
      await api('POST', '/hosts', {
        name: 'behind-jump-e2e',
        hostname: '127.0.0.1',
        port: sshdFixture.port,
        username: sshdFixture.username,
        auth_type: 'key',
        key_id: sshKey.id,
        jump_host_id: jumpHost.id,
      }),
    ).host;
    // Jump-hosted targets work through the built-in tunnel chain.
    const jumpSess = data(await api('POST', '/ssh/sessions', { host_id: behindJump.id }));
    eq(jumpSess.status, 'connected', 'built-in session connects through jump host');
    const runJump = await sseRun(jumpSess.id, 'echo E2E_JUMP_CHAIN_OK; exit\n');
    check(runJump.output.includes('E2E_JUMP_CHAIN_OK'), 'jump-chain terminal command output streamed');
    check(runJump.exit && runJump.exit.code === 0, 'jump-chain session exits cleanly');
    data(await api('DELETE', `/ssh/sessions/${jumpSess.id}`));

    // Kubernetes (K8s) host kind.
    const kubeHost = data(
      await api('POST', '/hosts', {
        name: 'kube-node-e2e',
        hostname: '127.0.0.1',
        port: sshdFixture.port,
        username: sshdFixture.username,
        auth_type: 'key',
        key_id: sshKey.id,
        kind: 'kubernetes',
      }),
    ).host;
    eq(kubeHost.kind, 'kubernetes', 'kubernetes host kind stored');
    eq(data(await api('GET', `/hosts/${kubeHost.id}`)).kind, 'kubernetes', 'kubernetes kind returned on GET');
    eq(data(await api('PATCH', `/hosts/${kubeHost.id}`, { kind: 'standard' })).host.kind, 'standard', 'host kind can change');
    data(await api('PATCH', `/hosts/${kubeHost.id}`, { kind: 'kubernetes' }));
    eq(errCode(await api('POST', '/hosts', { name: 'bad-kind', hostname: '10.0.0.1', username: 'u', auth_type: 'key', key_id: sshKey.id, kind: 'k8s-node' })), 'invalid_input', 'invalid host kind rejected');

    // ---- password-based key deployment: validation + auth failure + guards ----
    const deployNoPw = await api('POST', `/hosts/${sshHost.id}/deploy-key`, { key_id: sshKey.id });
    eq(deployNoPw.status, 400, 'deploy without saved password and without explicit password -> 400');
    eq(errCode(deployNoPw), 'password_required', 'deploy missing password error code');
    const deployBadPw = await api('POST', `/hosts/${sshHost.id}/deploy-key`, { key_id: sshKey.id, password: 'wrong-password' });
    eq(deployBadPw.status, 409, 'deploy with wrong password -> 409');
    eq(errCode(deployBadPw), 'auth_failed', 'deploy wrong password auth_failed');
    const pwSshHost = data(
      await api('POST', '/hosts', {
        name: 'sshd-pw-saved',
        hostname: '127.0.0.1',
        port: sshdFixture.port,
        username: sshdFixture.username,
        auth_type: 'password',
        password: 'saved-but-wrong',
      }),
    ).host;
    const deploySavedPw = await api('POST', `/hosts/${pwSshHost.id}/deploy-key`, { key_id: sshKey.id });
    eq(deploySavedPw.status, 409, 'deploy with wrong saved password -> 409');
    eq(errCode(deploySavedPw), 'auth_failed', 'deploy uses saved password when omitted');
    const deployUnreachable = await api('POST', `/hosts/${badHost.id}/deploy-key`, { key_id: sshKey.id, password: 'pw' });
    eq(deployUnreachable.status, 409, 'deploy to probe-failed host blocked');
    eq(errCode(deployUnreachable), 'host_unreachable', 'deploy probe-failed error code');
    const deployJump = await api('POST', `/hosts/${behindJump.id}/deploy-key`, { key_id: sshKey.id, password: 'pw' });
    eq(deployJump.status, 409, 'deploy through jump reaches target auth');
    eq(errCode(deployJump), 'auth_failed', 'deploy via jump host fails on target password auth');
    eq(errCode(await api('POST', `/hosts/${sshHost.id}/deploy-key`, { key_id: 'nope' })), 'invalid_input', 'deploy rejects non-integer key_id');
    eq(errCode(await api('POST', `/hosts/${sshHost.id}/deploy-key`, { key_id: sshKey.id, password: 'pw', bind_host: 'yes' })), 'invalid_input', 'deploy rejects non-boolean bind_host');
    eq((await api('POST', `/hosts/${sshHost.id}/deploy-key`, { key_id: 999999, password: 'pw' })).status, 404, 'deploy unknown key -> 404');
    const hostAfterDeployFail = data(await api('GET', `/hosts/${sshHost.id}`));
    eq(hostAfterDeployFail.key_id, sshKey.id, 'failed deploy leaves host binding unchanged');
    const pwHostAfterFail = data(await api('GET', `/hosts/${pwSshHost.id}`));
    eq(pwHostAfterFail.auth_type, 'password', 'failed deploy leaves password host auth unchanged');
    check(pwHostAfterFail.has_password === true, 'failed deploy keeps saved password');
    check(!fs.readFileSync(sshdFixture.authorized, 'utf8').includes('\n' + 'ssh-'), 'failed deploy did not touch authorized_keys');

    // ---- SSH local port forwarding (direct + jump chain) ----
    const echoServer = net.createServer((sock) => {
      sock.on('data', (d) => sock.write(d));
      sock.on('error', () => {});
    });
    await new Promise((resolve) => echoServer.listen(0, '127.0.0.1', resolve));
    const echoPort = echoServer.address().port;
    const echoRoundtrip = (port, payload, timeoutMs = 12000) =>
      new Promise((resolve) => {
        const sock = net.connect({ host: '127.0.0.1', port });
        let out = '';
        let done = false;
        const finish = (ok) => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          sock.destroy();
          resolve(ok);
        };
        const timer = setTimeout(() => finish(false), timeoutMs);
        sock.on('connect', () => sock.write(payload));
        sock.on('data', (d) => {
          out += d.toString();
          if (out.length >= payload.length) finish(out === payload);
        });
        sock.on('error', () => finish(false));
      });

    const pfLocalDirect = await freePort();
    const pfDirect = data(
      await api('POST', '/port-forwards', {
        name: 'e2e echo direct',
        via_host_id: sshHost.id,
        local_port: pfLocalDirect,
        remote_host: '127.0.0.1',
        remote_port: echoPort,
      }),
    ).forward;
    eq(pfDirect.name, 'e2e echo direct', 'port forward created');
    eq(pfDirect.via_host_name, 'sshd-local', 'port forward reports via host');
    eq(pfDirect.runtime.running, false, 'port forward initially stopped');
    eq(errCode(await api('POST', '/port-forwards', { name: 'dup', via_host_id: sshHost.id, local_port: pfLocalDirect, remote_host: '127.0.0.1', remote_port: echoPort })), 'port_conflict', 'duplicate local port rejected');
    eq(errCode(await api('POST', '/port-forwards', { name: 'bad', via_host_id: sshHost.id, local_port: 0, remote_host: '127.0.0.1', remote_port: echoPort })), 'invalid_input', 'invalid local port rejected');
    eq(errCode(await api('POST', '/port-forwards', { name: 'badhost', via_host_id: sshHost.id, local_port: await freePort(), remote_host: 'bad host', remote_port: echoPort })), 'invalid_input', 'invalid remote host rejected');
    eq((await api('POST', '/port-forwards/99999/start', {})).status, 404, 'starting unknown port forward -> 404');
    eq((await api('POST', '/port-forwards/99999/stop', {})).status, 200, 'stopping unknown port forward is a no-op');

    const pfStarted = data(await api('POST', `/port-forwards/${pfDirect.id}/start`, {}));
    eq(pfStarted.running, true, 'direct port forward started');
    eq(pfStarted.local_port, pfLocalDirect, 'runtime reports local port');
    check(await echoRoundtrip(pfLocalDirect, 'e2e-direct-forward'), 'direct port forward relays data');
    let pfList = data(await api('GET', '/port-forwards')).forwards;
    for (let i = 0; i < 80; i++) {
      pfList = data(await api('GET', '/port-forwards')).forwards;
      const cur = pfList.find((f) => f.id === pfDirect.id);
      if (cur && cur.runtime.total_connections >= 1 && cur.runtime.active_connections === 0) break;
      await sleep(50);
    }
    const pfDirectStatus = pfList.find((f) => f.id === pfDirect.id);
    check(pfDirectStatus.runtime.total_connections >= 1, 'port forward tracks connection count');
    eq(pfDirectStatus.runtime.active_connections, 0, 'port forward active connection count drops after close');
    eq(pfDirectStatus.runtime.last_error, '', 'port forward has no error');

    // Jump-chain rule: via host behind-jump-e2e connects through jump-role-e2e.
    const pfLocalJump = await freePort();
    const pfJumpRule = data(
      await api('POST', '/port-forwards', {
        name: 'e2e echo jump',
        via_host_id: behindJump.id,
        local_port: pfLocalJump,
        remote_host: '127.0.0.1',
        remote_port: echoPort,
      }),
    ).forward;
    const pfJumpStarted = data(await api('POST', `/port-forwards/${pfJumpRule.id}/start`, {}));
    eq(pfJumpStarted.running, true, 'jump-chain port forward started');
    check(await echoRoundtrip(pfLocalJump, 'e2e-jump-forward'), 'jump-chain port forward relays data');
    const pfPatched = data(await api('PATCH', `/port-forwards/${pfJumpRule.id}`, { name: 'e2e echo jump renamed' }));
    eq(pfPatched.forward.name, 'e2e echo jump renamed', 'port forward patched');
    eq(pfPatched.forward.runtime.running, false, 'patching a running port forward stops it');
    check(!(await echoRoundtrip(pfLocalJump, 'after-patch', 800)), 'patched forward no longer accepts connections');

    // Locking the vault closes every built-in SSH session (even with an open SSE stream) and all tunnels.
    const lockSess = data(await api('POST', '/ssh/sessions', { host_id: sshHost.id }));
    eq(data(await api('GET', '/ssh/sessions')).sessions.length, 1, 'session active before lock');
    const lockStreamCtrl = new AbortController();
    const lockStreamRes = await fetch(`${base}/api/ssh/sessions/${lockSess.id}/stream`, {
      headers: { 'X-Keymaker-Token': token, Accept: 'text/event-stream' },
      signal: lockStreamCtrl.signal,
    });
    eq(lockStreamRes.status, 200, 'SSE stream opened before lock');
    data(await api('POST', '/vault/lock'));
    eq(data(await api('POST', '/vault/unlock', { password: 'e2e-master-pass-2' })).unlocked, true, 'vault unlocks after lock test');
    eq(data(await api('GET', '/ssh/sessions')).sessions.length, 0, 'locking vault closes all built-in SSH sessions');
    lockStreamCtrl.abort();
    const pfAfterLock = data(await api('GET', '/port-forwards')).forwards.find((f) => f.id === pfDirect.id);
    eq(pfAfterLock.runtime.running, false, 'locking vault stops running port forwards');
    check(!(await echoRoundtrip(pfLocalDirect, 'after-lock', 800)), 'port forward stopped after vault lock');
    data(await api('DELETE', `/port-forwards/${pfDirect.id}`));
    data(await api('DELETE', `/port-forwards/${pfJumpRule.id}`));
    eq(data(await api('GET', '/port-forwards')).forwards.length, 0, 'port forwards deleted');
    await new Promise((resolve) => echoServer.close(resolve));

    // ---- MCP interface: popup auth, token, ssh_exec, kubectl ----
    {
      step('MCP authorization + tools');
      fs.mkdirSync(kubeDir, { recursive: true });
      const mcpKubeSecret = 'E2E_MCP_SECRET_KUBE_TOKEN';
      const mcpKubeContent =
        'apiVersion: v1\n' +
        'kind: Config\n' +
        'clusters:\n' +
        '- cluster:\n' +
        '    server: https://10.88.0.1:6443\n' +
        '  name: mcp-cluster\n' +
        'contexts:\n' +
        '- context:\n' +
        '    cluster: mcp-cluster\n' +
        '    user: mcp-admin\n' +
        '  name: mcp-ctx\n' +
        'current-context: mcp-ctx\n' +
        'users:\n' +
        '- name: mcp-admin\n' +
        '  user:\n' +
        `    token: ${mcpKubeSecret}\n`;
      fs.writeFileSync(path.join(kubeDir, 'mcp-e2e.yaml'), mcpKubeContent);
      const mcpKube = data(await api('POST', '/kube/configs/import', { filenames: ['mcp-e2e.yaml'] })).imported[0];
      check(Boolean(mcpKube), 'MCP fixture kubeconfig imported');

      const mcpInfo = data(await api('GET', '/mcp/info'));
      eq(mcpInfo.protocol, 'streamable-http', 'MCP info protocol');
      eq(mcpInfo.port, Number(mcpParsed.port), 'MCP info reports dedicated MCP port');
      check(parsed.port !== mcpParsed.port, 'MCP listener uses its own port separate from random UI/API port');
      eq(mcpInfo.endpoint, `${mcpBase}/mcp`, 'MCP endpoint URL uses dedicated port');
      eq(mcpInfo.auth_request_url, `${mcpBase}/mcp/auth/request`, 'MCP auth request URL');
      eq(mcpInfo.auth_status_url, `${mcpBase}/mcp/auth/status`, 'MCP auth status URL');
      eq((await raw('POST', '/mcp', { auth: false, body: { jsonrpc: '2.0', id: 1, method: 'ping' } })).status, 404, 'MCP endpoint not exposed on UI/API port');
      eq((await mcpRaw('GET', '/', { auth: false })).status, 404, 'MCP listener does not serve static UI');
      eq(errCode(await mcpRaw('GET', '/api/status', { auth: false })), 'not_found', 'MCP listener does not expose UI API');
      const mcpBadHost = await new Promise((resolve, reject) => {
        const req = http.request(
          { host: '127.0.0.1', port: Number(mcpParsed.port), path: '/mcp/auth/request', method: 'POST', headers: { Host: 'evil.example', 'Content-Type': 'application/json' } },
          (res) => {
            let body = '';
            res.on('data', (d) => { body += d.toString(); });
            res.on('end', () => resolve({ status: res.statusCode, body }));
          },
        );
        req.on('error', reject);
        req.end('{}');
      });
      eq(mcpBadHost.status, 403, 'non-loopback Host header rejected on MCP port');
      check(mcpBadHost.body.includes('forbidden_host'), 'MCP host check error code');

      // /api/mcp endpoints require the UI token; /mcp itself does not use the UI token.
      eq((await raw('GET', '/api/mcp/info', { auth: false })).status, 401, 'MCP management API requires UI token');
      const mcpPost = (body, headers = {}) => mcpRaw('POST', '/mcp', { auth: false, body, headers });
      const toolCall = (tok, name, args, headerMode = 'bearer') => {
        const headers = headerMode === 'bearer' ? { Authorization: `Bearer ${tok}` } : headerMode === 'session' ? { 'Mcp-Session-Id': tok } : { 'X-Keymaker-Mcp-Token': tok };
        return mcpPost({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name, arguments: args } }, headers);
      };
      const toolText = (res) => res.json?.result?.content?.[0]?.text ?? '';

      // Unauthenticated / invalid token behavior.
      eq((await mcpPost({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).status, 401, 'MCP tools/list without token -> 401');
      eq((await mcpPost({ jsonrpc: '2.0', id: 1, method: 'initialize' }, { Authorization: 'Bearer kmcp_invalid' })).status, 401, 'MCP initialize with invalid token -> 401 (no popup)');
      eq(data(await api('GET', '/mcp/requests')).requests.length, 0, 'invalid token did not create pending request');
      const notifRes = await mcpPost({ jsonrpc: '2.0', method: 'notifications/initialized' });
      eq(notifRes.status, 202, 'MCP notification acknowledged with 202');
      eq(notifRes.text, '', 'MCP notification has empty body');
      eq((await mcpRaw('GET', '/mcp', { auth: false })).status, 405, 'MCP GET unsupported -> 405');
      const badJson = await fetch(`${mcpBase}/mcp`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{not json' });
      eq(badJson.status, 400, 'MCP invalid JSON -> 400');
      eq((await badJson.json()).error.code, -32700, 'MCP parse error JSON-RPC code');

      // Authorization requests must carry an explicit command list and requested duration.
      const missingCmds = await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'bad-agent', duration_seconds: 600 } });
      eq(errCode(missingCmds), 'invalid_input', 'MCP auth request without commands rejected');
      const missingDur = await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'bad-agent', commands: ['list_hosts'] } });
      eq(errCode(missingDur), 'invalid_input', 'MCP auth request without duration rejected');
      const badDur = await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'bad-agent', commands: ['list_hosts'], duration_seconds: 10 } });
      eq(errCode(badDur), 'invalid_input', 'MCP auth request rejects too-short duration');
      const badCmd = await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'bad-agent', commands: [{ tool: 'ssh_exec', host_id: 999999, command: 'id' }], duration_seconds: 600 } });
      eq(errCode(badCmd), 'invalid_input', 'MCP auth request rejects unknown host in commands');
      const badKubeCmd = await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'bad-agent', commands: [{ tool: 'kubectl', config_id: mcpKube.id, args: ['config', 'view'] }], duration_seconds: 600 } });
      eq(errCode(badKubeCmd), 'invalid_input', 'MCP auth request rejects forbidden kubectl args');
      const noFp = await rawAt(mcpBase, 'POST', '/mcp/auth/request', { auth: false, body: { client_name: 'no-fp-agent', commands: ['list_hosts'], duration_seconds: 600 } });
      eq(errCode(noFp), 'invalid_input', 'MCP auth request without fingerprint rejected');
      check((noFp.json?.error?.message || '').includes('fingerprint'), 'missing fingerprint error mentions fingerprint');
      const secretBadFp = 'SECRET_BAD_FP WITH SPACE';
      const badFp = await rawAt(mcpBase, 'POST', '/mcp/auth/request', { auth: false, body: { client_name: 'bad-fp-agent', fingerprint: secretBadFp, commands: ['list_hosts'], duration_seconds: 600 } });
      eq(errCode(badFp), 'invalid_input', 'MCP auth request rejects invalid fingerprint');
      check(!badFp.text.includes('SECRET_BAD_FP'), 'fingerprint validation error never echoes fingerprint');
      const shortFp = await rawAt(mcpBase, 'POST', '/mcp/auth/request', { auth: false, body: { client_name: 'short-fp-agent', fingerprint: 'short', commands: ['list_hosts'], duration_seconds: 600 } });
      eq(errCode(shortFp), 'invalid_input', 'MCP auth request rejects too-short fingerprint');
      const nullFp = await rawAt(mcpBase, 'POST', '/mcp/auth/request', { auth: false, body: { client_name: 'null-fp-agent', fingerprint: null, commands: ['list_hosts'], duration_seconds: 600 } });
      eq(errCode(nullFp), 'invalid_input', 'MCP auth request rejects null fingerprint');
      eq(data(await api('GET', '/mcp/requests')).requests.length, 0, 'rejected auth requests create no popup entry');

      // Bootstrap auth request + popup approval via UI API.
      const mcpCmdMarker = 'E2E_MCP_CMD_MARK';
      const sshDirectCmd = `echo E2E_MCP_SSH_$((6*7)); echo ${mcpCmdMarker}; # ${mcpCmdMarker}`;
      const jumpCmd = 'echo E2E_MCP_JUMP_OK';
      const bootCommands = [
        { tool: 'list_hosts' },
        { tool: 'ssh_exec', host_id: sshHost.id, command: sshDirectCmd },
        { tool: 'ssh_exec', host_id: behindJump.id, command: jumpCmd },
        { tool: 'ssh_exec', host_id: badHost.id, command: 'echo hi' },
        { tool: 'list_kube_configs' },
        { tool: 'kubectl', config_id: mcpKube.id, args: ['get', 'pods', '-A'] },
        { tool: 'kubectl', config_id: mcpKube.id, args: ['hang'] },
      ];
      const boot = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'e2e-agent', client_version: '3.0', message: 'e2e please', commands: bootCommands, duration_seconds: 1200 } }));
      check(/^ar_[0-9a-f]+$/.test(boot.request_id), 'MCP auth request id generated');
      eq(boot.status, 'pending', 'MCP auth request starts pending');
      eq(boot.commands.length, 7, 'MCP auth request returns explicit command list');
      eq(boot.duration_seconds, 1200, 'MCP auth request carries requested duration');
      eq(boot.commands[1].host_name, 'sshd-local', 'MCP auth request enriches ssh command with host name');
      eq(boot.commands[5].config_id, mcpKube.id, 'MCP auth request resolves kubectl config');
      const pending1 = data(await api('GET', '/mcp/requests')).requests;
      const pendingBoot = pending1.find((r) => r.id === boot.request_id);
      check(Boolean(pendingBoot) && pendingBoot.client_name === 'e2e-agent' && pendingBoot.message === 'e2e please', 'pending MCP request visible to UI popup');
      eq(pendingBoot.commands.length, 7, 'pending request exposes command list to popup');
      eq(pendingBoot.duration_seconds, 1200, 'pending request exposes requested duration to popup');
      check(pendingBoot.scopes.includes('ssh') && pendingBoot.scopes.includes('kubernetes'), 'pending request derives scopes from commands');
      const pollPending = data(await mcpRaw('GET', `/mcp/auth/status?request_id=${boot.request_id}&poll_secret=${boot.poll_secret}`, { auth: false }));
      eq(pollPending.status, 'pending', 'MCP status poll pending before approval');
      eq(pollPending.commands.length, 7, 'MCP status poll exposes command list');
      eq(pollPending.duration_seconds, 1200, 'MCP status poll exposes requested duration');
      eq((await mcpRaw('GET', `/mcp/auth/status?request_id=${boot.request_id}&poll_secret=bad`, { auth: false })).status, 404, 'MCP status poll rejects wrong secret');
      eq(errCode(await api('POST', `/mcp/requests/${boot.request_id}/approve`, { ttl_seconds: 10 })), 'invalid_input', 'MCP approve rejects too-short TTL');
      // Approve without overriding TTL -> requested duration applies.
      const approved = data(await api('POST', `/mcp/requests/${boot.request_id}/approve`, {}));
      const agentToken = approved.grant.token;
      check(/^kmcp_[0-9a-f]+$/.test(agentToken), 'MCP token issued');
      eq(approved.grant.scopes.length, 2, 'MCP grant carries both scopes');
      eq(approved.grant.commands.length, 7, 'MCP grant stores approved command list');
      eq(approved.grant.duration_seconds, 1200, 'MCP grant uses requested duration by default');
      eq(approved.grant.expires_at - approved.grant.created_at, 1200, 'MCP grant expiry matches requested duration');
      const pollApproved = data(await mcpRaw('GET', `/mcp/auth/status?request_id=${boot.request_id}&poll_secret=${boot.poll_secret}`, { auth: false }));
      eq(pollApproved.status, 'approved', 'MCP status poll approved');
      eq(pollApproved.token, agentToken, 'MCP status poll returns token');
      eq(pollApproved.commands.length, 7, 'MCP status poll returns approved command list');
      eq(data(await api('GET', '/mcp/requests')).requests.length, 0, 'approved request leaves pending queue');
      const grants1 = data(await api('GET', '/mcp/grants')).grants;
      const listedGrant = grants1.find((g) => g.id === approved.grant.id && g.token === agentToken);
      check(Boolean(listedGrant) && listedGrant.commands.length === 7 && listedGrant.duration_seconds === 1200, 'grant listed for UI management with commands and duration');

      // MCP initialize + tools/list + tools/call via bearer token.
      const initRes = await mcpPost(
        { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'e2e-agent', version: '3.0' } } },
        { Authorization: `Bearer ${agentToken}` },
      );
      eq(initRes.status, 200, 'MCP initialize with token -> 200');
      eq(initRes.json.result.serverInfo.name, 'keymaker', 'MCP server info');
      eq(initRes.json.result.protocolVersion, '2025-03-26', 'MCP negotiated protocol version');
      eq(initRes.headers.get('mcp-session-id'), agentToken, 'MCP session header carries token');
      eq(initRes.headers.get('x-keymaker-mcp-token'), agentToken, 'MCP custom token header set');
      const expiresHeader = Number(initRes.headers.get('x-keymaker-mcp-token-expires'));
      check(expiresHeader > Math.floor(Date.now() / 1000) + 600, 'MCP token expiry header set');
      eq((await mcpPost({ jsonrpc: '2.0', method: 'notifications/initialized' }, { 'Mcp-Session-Id': agentToken })).status, 202, 'MCP initialized notification accepted via session header');
      const listRes = await mcpPost({ jsonrpc: '2.0', id: 2, method: 'tools/list' }, { Authorization: `Bearer ${agentToken}` });
      eq(listRes.status, 200, 'MCP tools/list -> 200');
      const toolNames = listRes.json.result.tools.map((t) => t.name).sort();
      eq(JSON.stringify(toolNames), JSON.stringify(['kubectl', 'list_hosts', 'list_kube_configs', 'ssh_exec']), 'MCP tools/list exposes scoped tools');
      const pingRes = await mcpPost({ jsonrpc: '2.0', id: 3, method: 'ping' }, { 'X-Keymaker-Mcp-Token': agentToken });
      eq(pingRes.status, 200, 'MCP ping accepted via X-Keymaker-Mcp-Token header');
      check(Boolean(pingRes.json.result), 'MCP ping returns result');
      eq((await mcpPost({ jsonrpc: '2.0', id: 4, method: 'no/such' }, { Authorization: `Bearer ${agentToken}` })).json.error.code, -32601, 'MCP unknown method -> -32601');

      // list_hosts metadata only.
      const hostsRes = await toolCall(agentToken, 'list_hosts', {});
      eq(hostsRes.status, 200, 'MCP list_hosts -> 200');
      eq(hostsRes.json.result.isError, false, 'MCP list_hosts is not an error');
      const hostsText = toolText(hostsRes);
      const hostsPayload = JSON.parse(hostsText);
      check(hostsPayload.hosts.some((h) => h.name === 'sshd-local') && hostsPayload.hosts.some((h) => h.name === 'behind-jump-e2e'), 'MCP list_hosts returns host metadata');
      for (const secret of [mcpKubeSecret, 'Db-Secret-10', 'saved-but-wrong', 'e2e-master-pass-2', sshKey.public_key.split(' ')[1]]) {
        check(!hostsText.includes(secret), 'MCP list_hosts hides secrets');
      }
      check(!hostsText.includes('private_key') && !hostsText.includes('public_key'), 'MCP list_hosts omits key material fields');
      const kubeOnlyHosts = await toolCall(agentToken, 'list_hosts', { kind: 'kubernetes' });
      check(JSON.parse(toolText(kubeOnlyHosts)).hosts.every((h) => h.kind === 'kubernetes'), 'MCP list_hosts kind filter works');

      // ssh_exec direct + jump chain; unlisted commands are rejected.
      const sshRes = await toolCall(agentToken, 'ssh_exec', { host_id: sshHost.id, command: sshDirectCmd, timeout_seconds: 15 });
      eq(sshRes.json.result.isError, false, 'MCP ssh_exec direct succeeded');
      const sshOut = JSON.parse(toolText(sshRes));
      check(sshOut.stdout.includes('E2E_MCP_SSH_42'), 'MCP ssh_exec captures stdout');
      eq(sshOut.exit_code, 0, 'MCP ssh_exec exit code 0');
      eq(sshOut.timed_out, false, 'MCP ssh_exec not timed out');
      const jumpExec = await toolCall(agentToken, 'ssh_exec', { host_id: behindJump.id, command: jumpCmd, timeout_seconds: 15 }, 'session');
      eq(jumpExec.json.result.isError, false, 'MCP ssh_exec through jump host succeeded');
      check(JSON.parse(toolText(jumpExec)).stdout.includes('E2E_MCP_JUMP_OK'), 'MCP ssh_exec jump output');
      const badExec = await toolCall(agentToken, 'ssh_exec', { host_id: badHost.id, command: 'echo hi', timeout_seconds: 5 });
      eq(badExec.json.result.isError, true, 'MCP ssh_exec unreachable host returns tool error');
      const missingExec = await toolCall(agentToken, 'ssh_exec', { host_id: sshHost.id });
      eq(missingExec.json.result.isError, true, 'MCP ssh_exec missing command returns tool error');
      const unlistedExec = await toolCall(agentToken, 'ssh_exec', { host_id: sshHost.id, command: 'echo NOT_LISTED' });
      eq(unlistedExec.json.error?.code, -32004, 'MCP ssh_exec unlisted command rejected');
      const wrongHostExec = await toolCall(agentToken, 'ssh_exec', { host_id: behindJump.id, command: sshDirectCmd });
      eq(wrongHostExec.json.error?.code, -32004, 'MCP ssh_exec same command on unlisted host rejected');

      // list_kube_configs + kubectl via temporary internal kubeconfig.
      const kubeListRes = await toolCall(agentToken, 'list_kube_configs', {});
      eq(kubeListRes.json.result.isError, false, 'MCP list_kube_configs succeeded');
      const kubeListText = toolText(kubeListRes);
      check(kubeListText.includes('mcp-e2e.yaml'), 'MCP list_kube_configs lists summary');
      check(!kubeListText.includes(mcpKubeSecret) && !kubeListText.includes('https://10.88.0.1'), 'MCP list_kube_configs hides kubeconfig secrets');

      fs.rmSync(kubectlCapture, { force: true });
      const kubeRes = await toolCall(agentToken, 'kubectl', { config_id: mcpKube.id, args: ['get', 'pods', '-A'], timeout_seconds: 15 });
      eq(kubeRes.json.result.isError, false, 'MCP kubectl succeeded');
      const kubeText = toolText(kubeRes);
      check(!kubeText.includes(mcpKubeSecret), 'MCP kubectl result never contains kubeconfig token');
      const kubeOut = JSON.parse(kubeText);
      check(kubeOut.stdout.includes('FAKE_KUBECTL_OK'), 'MCP kubectl runs fake kubectl');
      eq(kubeOut.exit_code, 0, 'MCP kubectl exit code 0');
      eq(kubeOut.config.id, mcpKube.id, 'MCP kubectl result identifies config');
      const captured = fs.readFileSync(kubectlCapture, 'utf8');
      check(captured.includes('ARGS=--kubeconfig ') && captured.includes('get pods -A'), 'MCP kubectl injects --kubeconfig internally');
      check(captured.includes('MODE=600'), 'MCP temporary kubeconfig is private (0600)');
      check(captured.includes(mcpKubeSecret), 'kubectl receives decrypted kubeconfig internally');
      const capturedPath = (captured.match(/^KUBE_PATH=(.+)$/m) || [])[1] || '';
      check(capturedPath.includes(`${path.sep}tmp${path.sep}kube${path.sep}kube-`), 'MCP temp kubeconfig lives in data_dir/tmp/kube');
      check(!fs.existsSync(capturedPath), 'MCP temp kubeconfig removed after kubectl');
      const mcpTmpDir = path.join(dataDir, 'tmp', 'kube');
      const leftovers = fs.existsSync(mcpTmpDir) ? fs.readdirSync(mcpTmpDir).filter((f) => f.startsWith('kube-')) : [];
      eq(leftovers.length, 0, 'no temp kubeconfig files left behind');

      fs.rmSync(kubectlCapture, { force: true });
      const unlistedKube = await toolCall(agentToken, 'kubectl', { config_id: mcpKube.id, args: ['get', 'nodes'] });
      eq(unlistedKube.json.error?.code, -32004, 'MCP kubectl unlisted args rejected');
      check(!fs.existsSync(kubectlCapture), 'unlisted kubectl args never launch kubectl');
      for (const badArgs of [['--kubeconfig', '/tmp/evil', 'get', 'pods'], ['config', 'view', '--raw'], ['get', 'pods', '--token=abc'], ['get', 'pods', '--client-certificate', '/x'], ['get', 'pods', '-s', 'https://evil'], ['get', 'pods', '--insecure-skip-tls-verify']]) {
        const fr = await toolCall(agentToken, 'kubectl', { config_id: mcpKube.id, args: badArgs });
        eq(fr.json.result.isError, true, `MCP kubectl rejects forbidden args ${badArgs.join(' ')}`);
        check(toolText(fr).includes('forbidden_argument'), 'MCP kubectl forbidden args error code');
      }
      check(!fs.existsSync(kubectlCapture), 'forbidden kubectl args never launch kubectl');
      const badSel = await toolCall(agentToken, 'kubectl', { config: 'missing-kube', args: ['get', 'pods'] });
      eq(badSel.json.result.isError, true, 'MCP kubectl unknown config selector is tool error');
      check(toolText(badSel).includes('kube_config_not_found'), 'MCP kubectl unknown config error code');
      const t0 = Date.now();
      const timeoutRes = await toolCall(agentToken, 'kubectl', { config_id: mcpKube.id, args: ['hang'], timeout_seconds: 1 });
      const elapsed = Date.now() - t0;
      const timeoutOut = JSON.parse(toolText(timeoutRes));
      eq(timeoutOut.timed_out, true, 'MCP kubectl timeout reported');
      eq(timeoutOut.exit_code, null, 'MCP kubectl timeout exit code is null');
      check(elapsed < 6000, 'MCP kubectl timeout kills process promptly');

      // Explicit sudo flag is part of the authorized command list.
      {
        const sudoCmd = { tool: 'ssh_exec', host_id: sshHost.id, command: 'systemctl status sshd', sudo: true };
        const sreq = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'sudo-e2e-agent', commands: [sudoCmd], duration_seconds: 600 } }));
        eq(sreq.commands.length, 1, 'sudo command request normalized');
        eq(sreq.commands[0].sudo, true, 'sudo flag carried in normalized command');
        eq(sreq.commands[0].command, 'systemctl status sshd', 'sudo command text preserved');
        check(!JSON.stringify(sreq).includes(mcpKubeSecret), 'sudo request does not leak secrets');
        const badSudo = await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'sudo-bad', commands: [{ tool: 'ssh_exec', host_id: sshHost.id, command: 'echo hi', sudo: 'yes' }], duration_seconds: 600 } });
        eq(errCode(badSudo), 'invalid_input', 'non-boolean sudo flag rejected in authorization request');
        const pendingSudo = data(await api('GET', '/mcp/requests')).requests.find((r) => r.client_name === 'sudo-e2e-agent');
        check(Boolean(pendingSudo) && pendingSudo.commands[0].sudo === true, 'pending sudo request visible to popup');
        data(await api('POST', `/mcp/requests/${sreq.request_id}/approve`, { ttl_seconds: 600 }));
        const pendingSudo2 = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'sudo-e2e-agent', commands: [sudoCmd], duration_seconds: 600 } }));
        const approvedSudo = data(await api('POST', `/mcp/requests/${pendingSudo2.request_id}/approve`, { ttl_seconds: 600 }));
        const sudoToken = approvedSudo.grant.token;
        eq(approvedSudo.grant.commands[0].sudo, true, 'grant stores sudo flag');
        const plainCall = await toolCall(sudoToken, 'ssh_exec', { host_id: sshHost.id, command: 'systemctl status sshd' });
        eq(plainCall.json.error?.code, -32004, 'approved sudo command not callable without sudo flag');
        const falseCall = await toolCall(sudoToken, 'ssh_exec', { host_id: sshHost.id, command: 'systemctl status sshd', sudo: false });
        eq(falseCall.json.error?.code, -32004, 'approved sudo command not callable with sudo=false');
        const otherSudo = await toolCall(sudoToken, 'ssh_exec', { host_id: sshHost.id, command: 'whoami', sudo: true });
        eq(otherSudo.json.error?.code, -32004, 'sudo command whitelist still exact');
        data(await api('DELETE', `/mcp/grants/${approvedSudo.grant.id}`));
        // clean the first approved grant (no longer needed)
        const grantsNow = data(await api('GET', '/mcp/grants')).grants;
        for (const g of grantsNow) if (g.client_name === 'sudo-e2e-agent') data(await api('DELETE', `/mcp/grants/${g.id}`));
      }

      // Command-restricted grant: kubernetes-only commands cannot call ssh tools.
      const kreq = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'kube-only-agent', commands: [{ tool: 'list_kube_configs' }, { tool: 'kubectl', config_id: mcpKube.id, args: ['get', 'pods', '-A'] }], duration_seconds: 600 } }));
      const kap = data(await api('POST', `/mcp/requests/${kreq.request_id}/approve`, { ttl_seconds: 600 }));
      eq(kap.grant.commands.length, 2, 'kubernetes-only grant stores its two commands');
      const kubeToken = kap.grant.token;
      const klist = await mcpPost({ jsonrpc: '2.0', id: 5, method: 'tools/list' }, { Authorization: `Bearer ${kubeToken}` });
      eq(JSON.stringify(klist.json.result.tools.map((t) => t.name).sort()), JSON.stringify(['kubectl', 'list_kube_configs']), 'kubernetes-only token sees only kubernetes tools');
      const kdenied = await toolCall(kubeToken, 'ssh_exec', { host_id: sshHost.id, command: 'echo nope' });
      eq(kdenied.json.error?.code, -32002, 'kubernetes-only token is denied ssh_exec');
      const kbad = await toolCall(kubeToken, 'no_such_tool', {});
      eq(kbad.json.error?.code, -32602, 'unknown tool -> -32602');

      // initialize without commands/duration is rejected before any popup is created.
      const initNoCmds = await mcpPost({ jsonrpc: '2.0', id: 19, method: 'initialize', params: { protocolVersion: '2025-03-26', clientInfo: { name: 'no-cmd-e2e', version: '1.0' } } });
      eq(initNoCmds.status, 400, 'initialize without command list rejected');
      eq(initNoCmds.json.error?.code, -32602, 'initialize missing command list error code');
      eq(data(await api('GET', '/mcp/requests')).requests.length, 0, 'rejected initialize creates no popup request');

      // Direct initialize without token must carry commands + duration and blocks until approved.
      const initWait = mcpPost({ jsonrpc: '2.0', id: 20, method: 'initialize', params: { protocolVersion: '2025-03-26', clientInfo: { name: 'popup-e2e', version: '1.2' }, commands: [{ tool: 'list_hosts' }], duration_seconds: 900, fingerprint: 'popup-e2e-fingerprint-0001' } });
      let popupReq = null;
      for (let i = 0; i < 80 && !popupReq; i += 1) {
        const list = data(await api('GET', '/mcp/requests')).requests;
        popupReq = list.find((r) => r.client_name === 'popup-e2e') || null;
        if (!popupReq) await sleep(40);
      }
      check(Boolean(popupReq), 'unauthenticated MCP initialize creates popup request');
      eq(popupReq.commands.length, 1, 'popup initialize carries explicit command list');
      eq(popupReq.commands[0].tool, 'list_hosts', 'popup initialize command is list_hosts');
      eq(popupReq.scopes.length, 1, 'popup initialize derives ssh scope from commands');
      eq(popupReq.scopes[0], 'ssh', 'popup initialize scope value');
      eq(popupReq.duration_seconds, 900, 'popup initialize carries requested duration');
      const popupApprove = data(await api('POST', `/mcp/requests/${popupReq.id}/approve`, {}));
      eq(popupApprove.grant.duration_seconds, 900, 'popup initialize grant defaults to requested duration');
      const initWaitRes = await initWait;
      eq(initWaitRes.status, 200, 'blocked initialize completes after approval');
      eq(initWaitRes.headers.get('mcp-session-id'), popupApprove.grant.token, 'blocked initialize returns issued token');
      const popupTools = await mcpPost({ jsonrpc: '2.0', id: 22, method: 'tools/list' }, { Authorization: `Bearer ${popupApprove.grant.token}` });
      eq(JSON.stringify(popupTools.json.result.tools.map((t) => t.name)), JSON.stringify(['list_hosts']), 'popup token only lists its approved tool');
      const popupDenied = await toolCall(popupApprove.grant.token, 'ssh_exec', { host_id: sshHost.id, command: sshDirectCmd });
      eq(popupDenied.json.error?.code, -32002, 'popup token cannot use unapproved tool');

      // Denied bootstrap request + denied blocked initialize.
      const dreq = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'denied-agent', commands: ['list_hosts'], duration_seconds: 600 } }));
      eq(dreq.commands.length, 1, 'shorthand list_hosts command normalized');
      eq(dreq.scopes.length, 1, 'denied request derives ssh scope');
      eq(data(await api('POST', `/mcp/requests/${dreq.request_id}/deny`, {})).denied, true, 'MCP request denied');
      eq(data(await mcpRaw('GET', `/mcp/auth/status?request_id=${dreq.request_id}&poll_secret=${dreq.poll_secret}`, { auth: false })).status, 'denied', 'denied request status');
      const deniedInit = mcpPost({ jsonrpc: '2.0', id: 21, method: 'initialize', params: { protocolVersion: '2025-03-26', clientInfo: { name: 'deny-e2e', version: '1.0' }, authorization: { commands: [{ tool: 'list_kube_configs' }], duration_seconds: 300, fingerprint: 'deny-e2e-fingerprint-0001' } } });
      let denyReq = null;
      for (let i = 0; i < 80 && !denyReq; i += 1) {
        const list = data(await api('GET', '/mcp/requests')).requests;
        denyReq = list.find((r) => r.client_name === 'deny-e2e') || null;
        if (!denyReq) await sleep(40);
      }
      check(Boolean(denyReq), 'second popup request observed');
      eq(denyReq.commands.length, 1, 'nested authorization command list carried into popup');
      eq(denyReq.commands[0].tool, 'list_kube_configs', 'nested authorization command tool');
      eq(denyReq.scopes[0], 'kubernetes', 'nested authorization derives kubernetes scope');
      eq(denyReq.duration_seconds, 300, 'nested authorization duration carried into popup');
      data(await api('POST', `/mcp/requests/${denyReq.id}/deny`, {}));
      const deniedInitRes = await deniedInit;
      eq(deniedInitRes.status, 403, 'denied initialize returns 403');

      // Individual revoke invalidates token immediately.
      eq(data(await api('DELETE', `/mcp/grants/${kap.grant.id}`)).revoked, true, 'MCP grant revoked via UI API');
      eq((await mcpPost({ jsonrpc: '2.0', id: 6, method: 'ping' }, { Authorization: `Bearer ${kubeToken}` })).status, 401, 'revoked MCP token rejected');

      // Vault lock revokes all remaining grants and blocks new bootstrap requests while locked.
      data(await api('POST', '/vault/lock'));
      eq((await mcpPost({ jsonrpc: '2.0', id: 7, method: 'ping' }, { Authorization: `Bearer ${agentToken}` })).status, 401, 'vault lock revokes all MCP tokens');
      const lockedReq = await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'locked-agent', commands: ['list_hosts'], duration_seconds: 600, fingerprint: 'locked-agent-fp-0001' } });
      eq(lockedReq.status, 403, 'locked vault denies MCP auth requests without revealing lock');
      eq(errCode(lockedReq), 'denied', 'locked vault MCP auth denial code');
      check(!lockedReq.text.includes('锁定') && !lockedReq.text.toLowerCase().includes('locked'), 'locked vault denial does not expose lock state');
      const lockedInit = await mcpPost({ jsonrpc: '2.0', id: 8, method: 'initialize', params: { clientInfo: { name: 'locked-init' }, commands: ['list_hosts'], duration_seconds: 600, fingerprint: 'locked-init-fp-0001' } });
      eq(lockedInit.status, 403, 'locked vault denies unauthenticated initialize without revealing lock');
      eq(lockedInit.json.error?.code, -32003, 'locked vault initialize denial JSON-RPC code');
      check(!lockedInit.text.includes('锁定') && !lockedInit.text.toLowerCase().includes('locked'), 'locked vault initialize denial does not expose lock state');
      eq(data(await api('POST', '/vault/unlock', { password: 'e2e-master-pass-2' })).unlocked, true, 'vault unlocks after MCP lock test');

      // Audit: metadata only, never secrets or command text.
      const mcpAudit = data(await api('GET', '/audit?limit=300')).entries;
      const mcpActions = new Set(mcpAudit.map((e) => e.action));
      for (const act of ['mcp.authorize', 'mcp.deny', 'mcp.revoke', 'mcp.ssh_exec', 'mcp.kubectl']) {
        check(mcpActions.has(act), `audit contains ${act}`);
      }
      let mcpLeaked = false;
      for (const e of mcpAudit) {
        if (!e.action.startsWith('mcp.')) continue;
        for (const secret of [mcpKubeSecret, mcpCmdMarker, agentToken, kubeToken, 'e2e-master-pass-2', 'Db-Secret-10']) {
          if ((e.detail || '').includes(secret) || (e.subject || '').includes(secret)) mcpLeaked = true;
        }
      }
      check(!mcpLeaked, 'MCP audit entries never contain secrets, tokens or command text');
      globalThis.__sawMcpAudit = true;

      // Cleanup MCP fixture kubeconfig so later .kube section starts from a clean vault/dir.
      data(await api('DELETE', `/kube/configs/${mcpKube.id}`));
      fs.rmSync(path.join(kubeDir, 'mcp-e2e.yaml'), { force: true });
      fs.rmSync(kubectlCapture, { force: true });
    }

    // ---- Kubernetes cluster entry: jump host + pods auto probe + pod connect ----
    {
      step('Kubernetes cluster entry: jump host + pods + pod connect');
      const entrySecret = 'E2E_KUBE_ENTRY_SECRET_TOKEN';
      const entryCfg =
        'apiVersion: v1\n' +
        'kind: Config\n' +
        'clusters:\n' +
        '- cluster:\n' +
        '    server: https://10.99.0.1:6443\n' +
        '  name: entry-prod\n' +
        'contexts:\n' +
        '- context:\n' +
        '    cluster: entry-prod\n' +
        '    user: entry-admin\n' +
        '  name: entry-ctx\n' +
        'current-context: entry-ctx\n' +
        'users:\n' +
        '- name: entry-admin\n' +
        '  user:\n' +
        `    token: ${entrySecret}\n`;
      fs.writeFileSync(path.join(kubeDir, 'kube-entry.yaml'), entryCfg);
      const entry = data(await api('POST', '/kube/configs/import', { filenames: ['kube-entry.yaml'] })).imported[0];
      check(Boolean(entry), 'cluster entry kubeconfig imported');
      eq(entry.server, 'https://10.99.0.1:6443', 'cluster entry exposes parsed server for card');
      eq(entry.jump_host_id, null, 'cluster entry starts direct');
      eq(entry.jump_host, null, 'cluster entry has no jump host initially');

      // Jump host configuration validation.
      eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, {})), 'invalid_input', 'cluster jump update requires jump_host_id');
      eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { jump_host_id: 'x' })), 'invalid_input', 'cluster jump rejects non-integer');
      eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { jump_host_id: -1 })), 'invalid_input', 'cluster jump rejects negative id');
      eq((await api('PATCH', `/kube/configs/${entry.id}`, { jump_host_id: 999999 })).status, 404, 'cluster jump rejects unknown host');
      const nonJumpReject = await api('PATCH', `/kube/configs/${entry.id}`, { jump_host_id: sshHost.id });
      eq(nonJumpReject.status, 400, 'cluster jump requires a host with jump role');
      eq(errCode(nonJumpReject), 'jump_invalid', 'cluster jump non-jump host error code');

      // Configure the jump host.
      const withJump = data(await api('PATCH', `/kube/configs/${entry.id}`, { jump_host_id: jumpHost.id })).config;
      eq(withJump.jump_host_id, jumpHost.id, 'cluster jump host stored');
      eq(withJump.jump_host.name, 'jump-role-e2e', 'cluster jump host name resolved');
      const listedWithJump = data(await api('GET', '/kube/configs')).configs.find((c) => c.id === entry.id);
      eq(listedWithJump.jump_host.id, jumpHost.id, 'kube config list includes jump host');

      // Auto-probe pods through jump tunnel using temporary kubeconfig + fake kubectl.
      const podsRes = data(await api('GET', `/kube/configs/${entry.id}/pods`));
      eq(podsRes.count, 2, 'pods probe returns parsed pod cards');
      eq(podsRes.used_jump, true, 'pods probe uses jump tunnel');
      eq(podsRes.cluster.id, entry.id, 'pods probe identifies cluster entry');
      eq(podsRes.cluster.jump_host.name, 'jump-role-e2e', 'pods payload carries jump host');
      const podWeb = podsRes.pods.find((p) => p.namespace === 'prod' && p.name === 'web-0');
      const podJob = podsRes.pods.find((p) => p.namespace === 'default' && p.name === 'job-x');
      check(Boolean(podWeb && podJob), 'pods payload contains both pods');
      eq(podWeb.phase, 'Running', 'pod phase parsed');
      eq(podWeb.ready, '1/1', 'pod ready fraction parsed');
      eq(podWeb.restarts, 1, 'pod restart count parsed');
      eq(podWeb.node_name, 'node-a', 'pod node parsed');
      eq(podWeb.pod_ip, '10.244.0.5', 'pod IP parsed');
      eq(podWeb.containers[0].name, 'app', 'pod container parsed');
      eq(podJob.phase, 'Pending', 'pending pod phase parsed');
      eq(podJob.reason, 'Unschedulable', 'pod reason parsed');
      eq(podJob.ready, '0/2', 'multi-container pod ready fraction');
      eq(podJob.containers.length, 2, 'multi-container pod containers parsed');
      eq(podJob.containers[1].state_reason, 'ImagePullBackOff', 'container waiting reason parsed');
      check(!JSON.stringify(podsRes).includes(entrySecret), 'pods probe never returns kubeconfig token');

      const kubeCapture = fs.readFileSync(kubectlCapture, 'utf8');
      check(kubeCapture.includes('--server https://127.0.0.1:'), 'jump pod probe injects local tunnel server');
      check(kubeCapture.includes('--tls-server-name 10.99.0.1'), 'jump pod probe preserves TLS server name');
      check(kubeCapture.includes('get pods --all-namespaces -o json'), 'pod probe runs all-namespaces JSON query');
      check(kubeCapture.includes('MODE=600'), 'pod probe temp kubeconfig is 0600');
      check(kubeCapture.includes(entrySecret), 'kubectl receives decrypted kubeconfig internally');
      const probeTmp = (kubeCapture.match(/^KUBE_PATH=(.+)$/m) || [])[1] || '';
      check(probeTmp.includes(`${path.sep}tmp${path.sep}kube${path.sep}kube-`), 'pod probe temp kubeconfig under data_dir/tmp/kube');
      check(!fs.existsSync(probeTmp), 'pod probe temp kubeconfig removed');
      const kubeTmpDir = path.join(dataDir, 'tmp', 'kube');
      const kubeLeftovers = fs.existsSync(kubeTmpDir) ? fs.readdirSync(kubeTmpDir).filter((f) => f.startsWith('kube-')) : [];
      eq(kubeLeftovers.length, 0, 'no kube temp files left after pod probe');

      // Pod connect validation + print_only.
      eq(errCode(await api('POST', `/kube/configs/${entry.id}/pods/connect`, { pod: 'web-0' })), 'invalid_input', 'pod connect requires namespace');
      eq(errCode(await api('POST', `/kube/configs/${entry.id}/pods/connect`, { namespace: 'prod' })), 'invalid_input', 'pod connect requires pod');
      eq(errCode(await api('POST', `/kube/configs/${entry.id}/pods/connect`, { namespace: 'bad ns', pod: 'web-0' })), 'invalid_input', 'pod connect validates namespace');
      eq(errCode(await api('POST', `/kube/configs/${entry.id}/pods/connect`, { namespace: 'prod', pod: '-oops' })), 'invalid_input', 'pod connect validates pod name');
      eq(errCode(await api('POST', `/kube/configs/${entry.id}/pods/connect`, { namespace: 'prod', pod: 'web-0', container: 'bad container' })), 'invalid_input', 'pod connect validates container name');
      eq((await api('POST', '/kube/configs/999999/pods/connect', { namespace: 'prod', pod: 'web-0' })).status, 404, 'pod connect unknown cluster -> 404');
      eq((await api('GET', '/kube/configs/999999/pods')).status, 404, 'pods list unknown cluster -> 404');
      const printed = data(await api('POST', `/kube/configs/${entry.id}/pods/connect`, { namespace: 'prod', pod: 'web-0', container: 'app', print_only: true }));
      eq(printed.ok, true, 'pod connect print-only ok');
      eq(printed.method, 'print', 'pod connect print-only method');
      eq(printed.namespace, 'prod', 'pod connect reports namespace');
      eq(printed.pod, 'web-0', 'pod connect reports pod');
      eq(printed.container, 'app', 'pod connect reports container');
      check(printed.command.includes('exec') && printed.command.includes('-it') && printed.command.includes("'prod'") && printed.command.includes("'web-0'") && printed.command.includes("'app'"), 'pod connect print-only command contains kubectl exec args');
      check(!printed.command.includes(entrySecret), 'pod connect command never contains kubeconfig token');
      check(!fs.existsSync(path.join(dataDir, 'tmp', 'connect')) || fs.readdirSync(path.join(dataDir, 'tmp', 'connect')).filter((f) => f.startsWith('kube-')).length === 0, 'print-only pod connect leaves no temp kubeconfig');

      if (process.platform === 'darwin') {
        fs.rmSync(fakeOpenRecord, { force: true });
        const launched = data(await api('POST', `/kube/configs/${entry.id}/pods/connect`, { namespace: 'prod', pod: 'web-0', container: 'app' }));
        eq(launched.ok, true, 'pod connect terminal launch ok');
        eq(launched.method, 'terminal', 'pod connect terminal method');
        check(fs.existsSync(fakeOpenRecord), 'pod connect invoked fake open');
        const openArgs = fs.readFileSync(fakeOpenRecord, 'utf8').split('\n').filter(Boolean);
        check(openArgs.includes('-a') && openArgs.includes('Terminal'), 'pod connect open uses Terminal app');
        const scriptPath = openArgs[openArgs.length - 1];
        check(fs.existsSync(scriptPath), 'pod connect launcher script exists');
        const scriptText = fs.readFileSync(scriptPath, 'utf8');
        check(scriptText.includes('#!/bin/sh') && scriptText.includes(' -l -c '), 'pod connect launcher uses login shell');
        const launcherLine = scriptText.split('\n').find((l) => l.includes(' -l -c ')) || '';
        const outerQuoted = launcherLine.slice(launcherLine.indexOf(' -l -c ') + 7);
        const innerCmd = outerQuoted.startsWith("'") && outerQuoted.endsWith("'")
          ? outerQuoted.slice(1, -1).replaceAll("'\\''", "'")
          : outerQuoted;
        check(innerCmd.includes('_km_kube_cfg=') && innerCmd.includes("trap 'rm -f -- \"$_km_kube_cfg\"' EXIT HUP INT TERM"), 'pod connect launcher cleans temp kubeconfig on exit');
        check(innerCmd.includes("'exec'") && innerCmd.includes("'-it'") && innerCmd.includes("'prod'") && innerCmd.includes("'web-0'") && innerCmd.includes("'app'") && innerCmd.includes('exec bash'), 'pod connect launcher embeds kubectl exec args');
        check(innerCmd.includes("'--server'") && innerCmd.includes('https://127.0.0.1:') && innerCmd.includes("'--tls-server-name'") && innerCmd.includes('10.99.0.1'), 'pod connect launcher uses jump tunnel flags');
        const tempCfgPath = (innerCmd.match(/_km_kube_cfg='([^']+)'/) || [])[1] || '';
        check(tempCfgPath.includes(`${path.sep}tmp${path.sep}connect${path.sep}kube-`), 'pod connect temp kubeconfig under data_dir/tmp/connect');
        check(fs.existsSync(tempCfgPath), 'pod connect temp kubeconfig exists before session starts');
        check((fs.statSync(tempCfgPath).mode & 0o077) === 0, 'pod connect temp kubeconfig is private (0600)');
        check(fs.readFileSync(tempCfgPath, 'utf8').includes(entrySecret), 'pod connect temp kubeconfig holds decrypted config internally');
        // Execute the generated launcher to verify kubectl invocation and cleanup trap.
        execFileSync('sh', [scriptPath], { env: { ...process.env, PATH: `${fakeBin}:${process.env.PATH || ''}` }, stdio: 'ignore' });
        const connectCapture = fs.readFileSync(kubectlCapture, 'utf8');
        check(connectCapture.includes('exec -it -n prod -c app web-0 -- sh -c'), 'pod connect invokes kubectl exec with namespace/container/pod');
        check(connectCapture.includes('--server https://127.0.0.1:'), 'pod connect kubectl uses jump tunnel');
        check(!fs.existsSync(tempCfgPath), 'pod connect temp kubeconfig removed after session ends');
        check(fs.existsSync(scriptPath), 'pod connect launcher script retained like host connect scripts');
      }

      // Clearing jump host switches the cluster entry back to direct kubectl access.
      const cleared = data(await api('PATCH', `/kube/configs/${entry.id}`, { jump_host_id: null })).config;
      eq(cleared.jump_host_id, null, 'cluster jump host cleared');
      eq(cleared.jump_host, null, 'cluster jump host cleared object');
      const directPods = data(await api('GET', `/kube/configs/${entry.id}/pods`));
      eq(directPods.used_jump, false, 'direct cluster probe does not use tunnel');
      const directCapture = fs.readFileSync(kubectlCapture, 'utf8');
      check(!directCapture.includes('--server https://127.0.0.1:') && !directCapture.includes('--tls-server-name'), 'direct cluster probe has no tunnel flags');
      const connectAudit = data(await api('GET', '/audit?limit=300')).entries;
      const kcActions = new Set(connectAudit.map((e) => e.action));
      check(kcActions.has('kube_config.jump'), 'audit contains kube_config.jump');
      if (process.platform === 'darwin') check(kcActions.has('kube_config.pod_connect'), 'audit contains kube_config.pod_connect');
      let kcLeak = false;
      for (const e of connectAudit) {
        if (e.action === 'kube_config.jump' || e.action === 'kube_config.pod_connect') {
          if (String(e.detail || '').includes(entrySecret) || String(e.subject || '').includes(entrySecret)) kcLeak = true;
        }
      }
      check(!kcLeak, 'cluster jump / pod connect audit never contains kubeconfig secrets');
      globalThis.__sawKubeClusterAudit = true;

      // Cleanup fixture cluster so later .kube step starts clean.
      // Built-in Pod terminal session (local PTY kubectl exec) over HTTP + SSE.
      data(await api('PATCH', `/kube/configs/${entry.id}`, { jump_host_id: jumpHost.id }));
      fs.writeFileSync(kubectlInteractiveFlag, '1');
      fs.rmSync(kubectlCapture, { force: true });
      const pSess = data(await api('POST', `/kube/configs/${entry.id}/pods/sessions`, { namespace: 'prod', pod: 'web-0', container: 'app', cols: 80, rows: 24 }));
      check(/^p[0-9a-f]+$/.test(pSess.id), 'pod terminal session id generated');
      eq(pSess.status, 'connected', 'pod terminal session connected');
      eq(pSess.cluster_id, entry.id, 'pod terminal session reports cluster');
      eq(pSess.namespace, 'prod', 'pod terminal session reports namespace');
      eq(pSess.pod, 'web-0', 'pod terminal session reports pod');
      eq(pSess.container, 'app', 'pod terminal session reports container');
      eq(data(await api('GET', '/kube/pod-sessions')).sessions.some((x) => x.id === pSess.id), true, 'pod terminal session listed');
      let pCap = '';
      for (let i = 0; i < 100; i += 1) {
        if (fs.existsSync(kubectlCapture)) pCap = fs.readFileSync(kubectlCapture, 'utf8');
        if (pCap.includes('exec -it')) break;
        await sleep(30);
      }
      check(pCap.includes('exec -it -n prod -c app web-0 -- sh -c'), 'pod terminal session runs kubectl exec args');
      check(pCap.includes('--server https://127.0.0.1:') && pCap.includes('--tls-server-name 10.99.0.1'), 'pod terminal session uses cluster jump tunnel');
      check(pCap.includes('MODE=600'), 'pod terminal temp kubeconfig is 0600');
      const pTempPath = (pCap.match(/^KUBE_PATH=(.+)$/m) || [])[1] || '';
      check(pTempPath.includes(`${path.sep}tmp${path.sep}connect${path.sep}kube-`) && fs.existsSync(pTempPath), 'pod terminal temp kubeconfig exists while session runs');
      // SSE stream from the pod PTY.
      const podStreamCtrl = new AbortController();
      const podStreamRes = await fetch(`${base}/api/kube/pod-sessions/${pSess.id}/stream`, { headers: { 'X-Keymaker-Token': token }, signal: podStreamCtrl.signal });
      eq(podStreamRes.status, 200, 'pod terminal SSE stream opened');
      let podOutput = '';
      let podExit = null;
      const podPump = (async () => {
        try {
          const reader = podStreamRes.body.getReader();
          const decoder = new TextDecoder();
          let buf = '';
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            for (;;) {
              const idx = buf.indexOf('\n\n');
              if (idx < 0) break;
              const frame = buf.slice(0, idx);
              buf = buf.slice(idx + 2);
              if (!frame.startsWith('data: ')) continue;
              const ev = JSON.parse(frame.slice(6));
              if (ev.type === 'output') podOutput += Buffer.from(ev.data, 'base64').toString('utf8');
              else if (ev.type === 'exit') podExit = ev;
            }
          }
        } catch {
          /* aborted */
        }
      })();
      const waitPodOutput = async (needle, timeoutMs = 8000) => {
        const deadline = Date.now() + timeoutMs;
        while (Date.now() < deadline) {
          if (podOutput.includes(needle)) return true;
          if (podExit && !podOutput.includes(needle)) return false;
          await sleep(30);
        }
        return podOutput.includes(needle);
      };
      check(await waitPodOutput('POD_FAKE_READY'), 'pod terminal PTY output streamed over SSE');
      eq(data(await api('POST', `/kube/pod-sessions/${pSess.id}/resize`, { cols: 100, rows: 30 })).resized, true, 'pod terminal resize accepted');
      eq(data(await api('POST', `/kube/pod-sessions/${pSess.id}/input`, { data: Buffer.from('hello-e2e\n', 'utf8').toString('base64') })).accepted, true, 'pod terminal input accepted');
      check(await waitPodOutput('POD_FAKE_ACK:hello-e2e'), 'pod terminal PTY input/output round-trip');
      data(await api('POST', `/kube/pod-sessions/${pSess.id}/input`, { data: Buffer.from('quit\n', 'utf8').toString('base64') }));
      const podDeadline = Date.now() + 8000;
      while (!podExit && Date.now() < podDeadline) await sleep(30);
      check(Boolean(podExit) && podExit.code === 0, 'pod terminal exits with kubectl exit code 0');
      eq(data(await api('GET', `/kube/pod-sessions/${pSess.id}`)).status, 'closed', 'pod terminal session status closed');
      podStreamCtrl.abort();
      await podPump;
      check(!fs.existsSync(pTempPath), 'pod terminal temp kubeconfig removed after session exit');
      data(await api('DELETE', `/kube/pod-sessions/${pSess.id}`));
      eq((await api('GET', `/kube/pod-sessions/${pSess.id}`)).status, 404, 'closed pod terminal session removed');
      fs.rmSync(kubectlInteractiveFlag, { force: true });

      data(await api('DELETE', `/kube/configs/${entry.id}`));
      fs.rmSync(path.join(kubeDir, 'kube-entry.yaml'), { force: true });
      fs.rmSync(kubectlInteractiveFlag, { force: true });
    }

    sshdFixture.stop();
    sshdFixture = null;
  }

  // -------------------------------------------------------------------------
  step('host MAC analysis on connect + merge requests');
  {
    const macSshd = sshdFixture || (await startSshd(path.join(tmp, 'sshd-mac')));
    if (!macSshd) {
      console.log('  (sshd unavailable, skipping host MAC connect checks)');
    } else {
      // Dismiss any requests created while earlier SSH-client steps connected multiple local hosts.
      for (const req of data(await api('GET', '/hosts/merge-requests')).requests) {
        await api('POST', `/hosts/merge-requests/${req.id}/dismiss`, {});
      }
      eq(data(await api('GET', '/hosts/merge-requests')).requests.length, 0, 'merge request queue cleared before MAC step');
      const macKey = data(await api('POST', '/keys', { name: 'mac-connect-key', type: 'ed25519' })).key;
      fs.appendFileSync(macSshd.authorized, macKey.public_key + '\n');
      const fresh = data(await api('POST', '/hosts', { name: 'mac-conn-fresh', hostname: '127.0.0.1', port: macSshd.port, username: macSshd.username, auth_type: 'key', key_id: macKey.id })).host;
      eq(fresh.mac_address, '', 'new host has no MAC before connecting');
      const sess = data(await api('POST', '/ssh/sessions', { host_id: fresh.id, cols: 80, rows: 24 }));
      eq(sess.status, 'connected', 'SSH session connected for MAC analysis');
      await api('DELETE', `/ssh/sessions/${sess.id}`);
      const analyzed = data(await api('GET', `/hosts/${fresh.id}`));
      check(/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(analyzed.mac_address), 'connection analysis stores detected MAC');
      const reqs = data(await api('GET', '/hosts/merge-requests')).requests;
      eq(reqs.length, 1, 'same MAC connection queues a merge request for both new and existing hosts');
      eq(reqs[0].host_id, fresh.id, 'merge request keeps connected host');
      eq(reqs[0].host_name, 'mac-conn-fresh', 'merge request host name');
      check(reqs[0].duplicate_ids.length >= 1 && reqs[0].duplicate_names.length === reqs[0].duplicate_ids.length, 'merge request lists existing same-MAC duplicates');
      check(reqs[0].duplicate_names.includes('sshd-local'), 'merge request finds existing host with same MAC');
      check(!reqs[0].duplicate_names.includes('mac-conn-fresh'), 'merge request does not duplicate connected host');
      eq(reqs[0].mac_address, analyzed.mac_address, 'merge request reports detected MAC');
      const dismissed = data(await api('POST', `/hosts/merge-requests/${reqs[0].id}/dismiss`, {}));
      eq(dismissed.dismissed, true, 'dismiss merge request');
      eq(data(await api('GET', '/hosts/merge-requests')).requests.length, 0, 'dismissed request removed from queue');
      eq(errCode(await api('POST', `/hosts/merge-requests/${reqs[0].id}/dismiss`, {})), 'not_found', 're-dismissing missing merge request -> not_found');
      eq(errCode(await api('POST', '/hosts/merge-requests/hmr_missing/approve', {})), 'not_found', 'approving missing merge request -> not_found');
      // Reconnecting the same host does not prompt again during this process.
      const sess2 = data(await api('POST', '/ssh/sessions', { host_id: fresh.id, cols: 80, rows: 24 }));
      eq(sess2.status, 'connected', 'reconnect for dismissed pair');
      await api('DELETE', `/ssh/sessions/${sess2.id}`);
      eq(data(await api('GET', '/hosts/merge-requests')).requests.length, 0, 'dismissed same-MAC pair is not prompted again');
      eq(data(await api('GET', `/hosts/${fresh.id}`)).name, 'mac-conn-fresh', 'dismissed host remains intact');
      data(await api('DELETE', `/hosts/${fresh.id}`));

      // Stored MAC is reported in host metadata; creating duplicate MAC records does not merge silently.
      const hm1 = data(await api('POST', '/hosts', { name: 'mac-stored-1', hostname: '10.31.0.1', username: 'ops', auth_type: 'password', password: 'pw1', mac_address: 'AA-BB-CC-DD-EE-AA' })).host;
      const hm2 = data(await api('POST', '/hosts', { name: 'mac-stored-2', hostname: '10.31.0.2', username: 'ops', auth_type: 'password', password: 'pw2', mac_address: 'aa:bb:cc:dd:ee:aa' })).host;
      eq(hm1.mac_address, 'aa:bb:cc:dd:ee:aa', 'explicit MAC normalized in API metadata');
      eq(hm2.mac_address, hm1.mac_address, 'second explicit MAC stored without create-time merge');
      const both = data(await api('GET', '/hosts')).hosts;
      check(both.some((h) => h.id === hm1.id) && both.some((h) => h.id === hm2.id), 'same-MAC hosts remain separate until merge confirmed');
      eq(errCode(await api('POST', '/hosts', { name: 'bad-mac', hostname: '10.31.0.9', username: 'ops', auth_type: 'password', password: 'pw', mac_address: 'zz:bb:cc:dd:ee:aa' })), 'invalid_input', 'invalid MAC rejected');
      data(await api('DELETE', `/hosts/${hm1.id}`));
      data(await api('DELETE', `/hosts/${hm2.id}`));
      globalThis.__sawHostMergeAudit = false;
      if (macSshd !== sshdFixture) macSshd.stop();
    }
  }

  // -------------------------------------------------------------------------
  step('.kube kubeconfig import/export');
  {
    eq(data(await api('GET', '/status')).kube_dir, kubeDir, 'status exposes kube_dir');
    fs.mkdirSync(kubeDir, { recursive: true });
    const kubeCfg1 =
      'apiVersion: v1\n' +
      'kind: Config\n' +
      'clusters:\n' +
      '- cluster:\n' +
      '    server: https://10.77.0.1:6443\n' +
      '  name: prod\n' +
      'contexts:\n' +
      '- context:\n' +
      '    cluster: prod\n' +
      '    user: admin\n' +
      '  name: prod-ctx\n' +
      'current-context: prod-ctx\n' +
      'users:\n' +
      '- name: admin\n' +
      '  user:\n' +
      '    token: E2E_SUPER_SECRET_KUBE_TOKEN\n';
    const kubeCfg2 =
      'apiVersion: v1\n' +
      'kind: Config\n' +
      'clusters:\n' +
      '- cluster:\n' +
      '    server: https://10.77.0.2:6443\n' +
      '  name: stg\n' +
      'contexts: []\n' +
      'current-context: ""\n';
    fs.writeFileSync(path.join(kubeDir, 'config'), kubeCfg1);
    fs.writeFileSync(path.join(kubeDir, 'staging.yaml'), kubeCfg2);
    fs.writeFileSync(path.join(kubeDir, 'invalid.txt'), 'plain text not kubeconfig\n');
    fs.symlinkSync(path.join(kubeDir, 'config'), path.join(kubeDir, 'link.yaml'));

    const kscan1 = data(await api('GET', '/kube/scan'));
    eq(kscan1.kube_dir, kubeDir, 'kube scan reports kube dir');
    eq(kscan1.exists, true, 'kube dir exists');
    eq(kscan1.candidates.length, 3, 'kube scan lists top-level regular files only');
    const configCand = kscan1.candidates.find((c) => c.filename === 'config');
    check(Boolean(configCand), 'kube scan includes config');
    eq(configCand.current_context, 'prod-ctx', 'kube scan parses current-context');
    eq(configCand.clusters, 1, 'kube scan counts clusters');
    eq(configCand.contexts, 1, 'kube scan counts contexts');
    eq(configCand.users, 1, 'kube scan counts users');
    eq(configCand.imported, false, 'kube config not imported yet');
    eq(kscan1.candidates.find((c) => c.filename === 'invalid.txt').valid, false, 'invalid kubeconfig flagged');

    const kimp1 = data(await api('POST', '/kube/configs/import', { filenames: ['config', 'staging.yaml', 'invalid.txt', 'missing.yaml'] }));
    eq(kimp1.imported.length, 2, 'two kubeconfigs imported');
    eq(kimp1.skipped.length, 2, 'invalid and missing kubeconfigs skipped');
    const skipMap = Object.fromEntries(kimp1.skipped.map((s) => [s.filename, s.code]));
    eq(skipMap['invalid.txt'], 'invalid_kubeconfig', 'invalid kubeconfig skip code');
    eq(skipMap['missing.yaml'], 'file_not_found', 'missing kubeconfig skip code');
    const kcfg = kimp1.imported.find((c) => c.filename === 'config');
    const kstg = kimp1.imported.find((c) => c.filename === 'staging.yaml');
    check(Boolean(kcfg && kstg), 'imported metadata returned');
    eq(kcfg.current_context, 'prod-ctx', 'imported kubeconfig metadata');
    eq(kcfg.clusters, 1, 'imported kubeconfig cluster count');
    eq(kcfg.size, Buffer.byteLength(kubeCfg1), 'imported kubeconfig size');

    // Vault content is sealed, never plaintext.
    if (DatabaseSync) {
      const db = new DatabaseSync(path.join(dataDir, 'keymaker.db'));
      const row = db.prepare('SELECT content_enc FROM kube_configs WHERE id = ?').get(kcfg.id);
      db.close();
      check(String(row.content_enc).startsWith('v1:'), 'kubeconfig stored as sealed ciphertext');
      check(!String(row.content_enc).includes('E2E_SUPER_SECRET_KUBE_TOKEN'), 'kubeconfig token not stored in plaintext');
    }

    const klist1 = data(await api('GET', '/kube/configs'));
    eq(klist1.configs.length, 2, 'vault lists two kubeconfigs');
    eq(klist1.kube_dir, kubeDir, 'kube config list reports dir');

    const kscan2 = data(await api('GET', '/kube/scan'));
    eq(kscan2.candidates.find((c) => c.filename === 'config').imported, true, 'rescan marks imported kubeconfig');

    // Export with a new filename, same-content no-op, overwrite conflict, symlink refusal.
    const kexp = data(await api('POST', `/kube/configs/${kcfg.id}/export`, { filename: 'restored.yaml' }));
    eq(kexp.unchanged, false, 'kubeconfig exported');
    eq(kexp.path, path.join(kubeDir, 'restored.yaml'), 'kubeconfig export path');
    eq(fs.readFileSync(path.join(kubeDir, 'restored.yaml'), 'utf8'), kubeCfg1, 'exported kubeconfig content matches');
    check((fs.statSync(path.join(kubeDir, 'restored.yaml')).mode & 0o077) === 0, 'exported kubeconfig is private (0600)');
    const kexpSame = data(await api('POST', `/kube/configs/${kcfg.id}/export`, { filename: 'restored.yaml' }));
    eq(kexpSame.unchanged, true, 'exporting identical kubeconfig is a no-op success');
    fs.writeFileSync(path.join(kubeDir, 'existing.yaml'), 'different\n');
    eq(errCode(await api('POST', `/kube/configs/${kcfg.id}/export`, { filename: 'existing.yaml' })), 'file_exists', 'kubeconfig export refuses existing different file');
    const kexpOver = data(await api('POST', `/kube/configs/${kcfg.id}/export`, { filename: 'existing.yaml', overwrite: true }));
    eq(kexpOver.unchanged, false, 'kubeconfig overwrite export succeeds');
    eq(fs.readFileSync(path.join(kubeDir, 'existing.yaml'), 'utf8'), kubeCfg1, 'overwritten kubeconfig content matches');
    const realTarget = path.join(tmp, 'kube-real-target.txt');
    fs.writeFileSync(realTarget, 'UNTOUCHED');
    fs.symlinkSync(realTarget, path.join(kubeDir, 'link-target.yaml'));
    eq(errCode(await api('POST', `/kube/configs/${kcfg.id}/export`, { filename: 'link-target.yaml', overwrite: true })), 'unsafe_path', 'kubeconfig export refuses symlink target');
    eq(fs.readFileSync(realTarget, 'utf8'), 'UNTOUCHED', 'symlink target untouched');
    eq(errCode(await api('POST', `/kube/configs/${kcfg.id}/export`, { filename: '../escape.yaml' })), 'invalid_input', 'kubeconfig export rejects path traversal');

    // Changed local file -> update candidate -> import updates existing vault row.
    const kubeCfg1b = kubeCfg1.replaceAll('10.77.0.1', '10.77.0.9').replaceAll('prod-ctx', 'prod-ctx-v2').replaceAll('E2E_SUPER_SECRET_KUBE_TOKEN', 'E2E_SUPER_SECRET_KUBE_TOKEN_2');
    fs.writeFileSync(path.join(kubeDir, 'config'), kubeCfg1b);
    const kscan3 = data(await api('GET', '/kube/scan'));
    const updCand = kscan3.candidates.find((c) => c.filename === 'config');
    eq(updCand.imported, false, 'changed kubeconfig is not imported anymore');
    eq(updCand.update_available, true, 'changed kubeconfig marked for update');
    const kimp2 = data(await api('POST', '/kube/configs/import', { filenames: ['config'] }));
    eq(kimp2.updated.length, 1, 'changed kubeconfig updates existing record');
    eq(kimp2.updated[0].id, kcfg.id, 'update keeps kubeconfig id');
    eq(kimp2.updated[0].current_context, 'prod-ctx-v2', 'updated metadata refreshed');
    eq(data(await api('GET', '/kube/configs')).configs.length, 2, 'no duplicate kubeconfig created');
    const kimp3 = data(await api('POST', '/kube/configs/import', { filenames: ['config'] }));
    eq(kimp3.skipped[0]?.code, 'already_imported', 're-importing unchanged kubeconfig skipped');

    data(await api('DELETE', `/kube/configs/${kstg.id}`));
    eq(data(await api('GET', '/kube/configs')).configs.length, 1, 'kubeconfig deleted from vault');
    check(fs.existsSync(path.join(kubeDir, 'staging.yaml')), 'deleting vault kubeconfig leaves local file intact');
    eq((await api('POST', `/kube/configs/${kstg.id}/export`, {})).status, 404, 'exporting deleted kubeconfig -> 404');

    data(await api('POST', '/vault/lock'));
    eq(errCode(await api('GET', '/kube/configs')), 'vault_locked', 'locked vault blocks kube config list');
    eq(errCode(await api('GET', '/kube/scan')), 'vault_locked', 'locked vault blocks kube scan');
    eq(data(await api('POST', '/vault/unlock', { password: 'e2e-master-pass-2' })).unlocked, true, 'vault unlocks after kube lock test');
  }

  // -------------------------------------------------------------------------
  step('Kubernetes config edit entries (name / context / jump host)');
  {
    const twoCtx =
      'apiVersion: v1\n' +
      'kind: Config\n' +
      'clusters:\n' +
      '- cluster:\n' +
      '    server: https://10.66.0.1:6443\n' +
      '  name: e1\n' +
      '- cluster:\n' +
      '    server: https://10.66.0.2:6443\n' +
      '  name: e2\n' +
      'contexts:\n' +
      '- context:\n' +
      '    cluster: e1\n' +
      '    user: eu1\n' +
      '  name: edit-ctx-1\n' +
      '- context:\n' +
      '    cluster: e2\n' +
      '    user: eu2\n' +
      '  name: edit-ctx-2\n' +
      'current-context: edit-ctx-1\n' +
      'users:\n' +
      '- name: eu1\n' +
      '  user:\n' +
      '    token: E2E_EDIT_SECRET_ONE\n' +
      '- name: eu2\n' +
      '  user:\n' +
      '    token: E2E_EDIT_SECRET_TWO\n';
    fs.mkdirSync(kubeDir, { recursive: true });
    fs.writeFileSync(path.join(kubeDir, 'edit-entry.yaml'), twoCtx);
    const entry = data(await api('POST', '/kube/configs/import', { filenames: ['edit-entry.yaml'] })).imported[0];
    check(Boolean(entry), 'edit fixture kubeconfig imported');
    eq(entry.server, 'https://10.66.0.1:6443', 'imported entry initial server');
    const detail = data(await api('GET', `/kube/configs/${entry.id}`));
    eq(detail.available_contexts.length, 2, 'kube config detail lists available contexts');
    eq(detail.available_contexts[0].name, 'edit-ctx-1', 'context detail name 1');
    eq(detail.available_contexts[0].cluster, 'e1', 'context detail cluster 1');
    eq(detail.available_contexts[0].server, 'https://10.66.0.1:6443', 'context detail server 1');
    eq(detail.available_contexts[0].current, true, 'first context is current');
    eq(detail.available_contexts[1].name, 'edit-ctx-2', 'context detail name 2');
    eq(detail.available_contexts[1].server, 'https://10.66.0.2:6443', 'context detail server 2');
    eq(detail.available_contexts[1].current, false, 'second context not current');
    // Structured editor detail exposes every parsed field; metadata contexts still omit credentials.
    eq(detail.format, 'yaml', 'kube config detail reports yaml format');
    eq(detail.kubeconfig.clusters.length, 2, 'detail kubeconfig exposes clusters');
    eq(detail.kubeconfig.clusters[0].cluster.server, 'https://10.66.0.1:6443', 'detail exposes cluster server');
    eq(detail.kubeconfig.clusters[1].name, 'e2', 'detail exposes cluster name');
    eq(detail.kubeconfig.contexts.length, 2, 'detail exposes contexts');
    eq(detail.kubeconfig.contexts[1].context.cluster, 'e2', 'detail exposes context cluster reference');
    eq(detail.kubeconfig['current-context'], 'edit-ctx-1', 'detail exposes current-context');
    eq(detail.kubeconfig.users[0].user.token, 'E2E_EDIT_SECRET_ONE', 'detail exposes user token for editing');
    eq(detail.kubeconfig.users[1].user.token, 'E2E_EDIT_SECRET_TWO', 'detail exposes second user token for editing');
    check(!JSON.stringify(detail.available_contexts).includes('E2E_EDIT_SECRET_ONE'), 'available_contexts still hides credentials');

    // Rename, switch current context, and configure jump host in one PATCH.
    const tempJump = data(await api('POST', '/hosts', { name: 'edit-jump', hostname: '10.0.0.77', username: 'ops', auth_type: 'password', password: 'jump-pass-1', is_jump: true })).host;
    const patched = data(await api('PATCH', `/kube/configs/${entry.id}`, { name: 'Edited Entry', current_context: 'edit-ctx-2', jump_host_id: tempJump.id })).config;
    eq(patched.name, 'Edited Entry', 'entry name updated');
    eq(patched.current_context, 'edit-ctx-2', 'entry current context updated');
    eq(patched.server, 'https://10.66.0.2:6443', 'entry server follows new context');
    eq(patched.jump_host_id, tempJump.id, 'entry jump host set in edit');
    eq(patched.name, 'Edited Entry', 'entry returned');
    // Editing context later keeps name and jump host.
    const switchedBack = data(await api('PATCH', `/kube/configs/${entry.id}`, { current_context: 'edit-ctx-1' })).config;
    eq(switchedBack.current_context, 'edit-ctx-1', 'context switched back');
    eq(switchedBack.server, 'https://10.66.0.1:6443', 'server follows switched-back context');
    eq(switchedBack.name, 'Edited Entry', 'name preserved on context-only patch');
    eq(switchedBack.jump_host_id, tempJump.id, 'jump host preserved on context-only patch');
    const backToTwo = data(await api('PATCH', `/kube/configs/${entry.id}`, { current_context: 'edit-ctx-2' })).config;
    eq(backToTwo.current_context, 'edit-ctx-2', 'context switched to second again');
    // Validation errors.
    eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, {})), 'invalid_input', 'empty edit rejected');
    eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { name: '   ' })), 'invalid_input', 'empty entry name rejected');
    eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { current_context: 'no-such-context' })), 'invalid_input', 'unknown context rejected');
    eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { jump_host_id: host1.id })), 'jump_invalid', 'editing jump host still requires jump role');
    // Exported file contains rewritten current-context while preserving other lines/tokens.
    const exp = data(await api('POST', `/kube/configs/${entry.id}/export`, { filename: 'edit-entry-out.yaml' }));
    const exported = fs.readFileSync(path.join(kubeDir, 'edit-entry-out.yaml'), 'utf8');
    check(exported.includes('current-context: edit-ctx-2\n') && !exported.includes('current-context: edit-ctx-1'), 'exported kubeconfig has rewritten current-context');
    check(exported.includes('E2E_EDIT_SECRET_ONE') && exported.includes('E2E_EDIT_SECRET_TWO'), 'exported kubeconfig keeps credential lines');
    check(exp.unchanged === false, 'exported edited kubeconfig');

    // Structured full kubeconfig editing: add cluster/context/user, edit every field, keep YAML format.
    const structured = JSON.parse(JSON.stringify(detail.kubeconfig));
    structured.clusters[0].cluster.server = 'https://10.66.0.11:6443';
    structured.clusters[0].cluster['insecure-skip-tls-verify'] = false;
    structured.clusters.push({ name: 'e3', cluster: { server: 'https://10.66.0.3:6443', 'proxy-url': 'http://proxy.e2e:8080' } });
    structured.contexts[0].context.namespace = 'prod-ns';
    structured.contexts.push({ name: 'edit-ctx-3', context: { cluster: 'e3', user: 'eu3', namespace: 'kube-system' } });
    structured['current-context'] = 'edit-ctx-3';
    structured.users.push({ name: 'eu3', user: { token: 'E2E_EDIT_SECRET_THREE', exec: { command: 'aws', args: ['eks', 'get-token'], env: [{ name: 'AWS_PROFILE', value: 'dev' }] } } });
    structured.preferences = { colors: true };
    const fullPatched = data(await api('PATCH', `/kube/configs/${entry.id}`, { name: 'Structured Entry', kubeconfig: structured })).config;
    eq(fullPatched.name, 'Structured Entry', 'structured patch updates entry name');
    eq(fullPatched.current_context, 'edit-ctx-3', 'structured patch updates current-context');
    eq(fullPatched.server, 'https://10.66.0.3:6443', 'structured patch updates resolved cluster server');
    eq(fullPatched.clusters, 3, 'structured patch updates cluster count');
    eq(fullPatched.contexts, 3, 'structured patch updates context count');
    eq(fullPatched.users, 3, 'structured patch updates user count');
    eq(fullPatched.jump_host_id, tempJump.id, 'structured patch preserves jump host when omitted');
    const fullDetail = data(await api('GET', `/kube/configs/${entry.id}`));
    eq(fullDetail.kubeconfig.clusters[2].cluster['proxy-url'], 'http://proxy.e2e:8080', 'structured edit persisted cluster proxy-url');
    eq(fullDetail.kubeconfig.contexts[0].context.namespace, 'prod-ns', 'structured edit persisted context namespace');
    eq(fullDetail.kubeconfig.contexts[2].context.user, 'eu3', 'structured edit persisted new context');
    eq(fullDetail.kubeconfig.users[2].user.token, 'E2E_EDIT_SECRET_THREE', 'structured edit persisted new user token');
    eq(fullDetail.kubeconfig.users[2].user.exec.args[1], 'get-token', 'structured edit persisted nested exec args');
    eq(fullDetail.kubeconfig.users[2].user.exec.env[0].value, 'dev', 'structured edit persisted nested exec env');
    eq(fullDetail.kubeconfig.preferences.colors, true, 'structured edit persisted top-level extra field');
    const fullExp = data(await api('POST', `/kube/configs/${entry.id}/export`, { filename: 'edit-entry-structured.yaml' }));
    const structuredOut = fs.readFileSync(path.join(kubeDir, 'edit-entry-structured.yaml'), 'utf8');
    check(fullExp.unchanged === false, 'structured export rewrote file');
    check(structuredOut.includes('https://10.66.0.3:6443'), 'structured export contains new cluster server');
    check(structuredOut.includes('edit-ctx-3') && structuredOut.includes('kube-system'), 'structured export contains edited context fields');
    check(structuredOut.includes('E2E_EDIT_SECRET_THREE') && structuredOut.includes('proxy.e2e:8080'), 'structured export contains new credentials and proxy');
    check(structuredOut.includes('AWS_PROFILE'), 'structured export contains nested extra fields');

    // Structured edit validation.
    const badStructured = JSON.parse(JSON.stringify(fullDetail.kubeconfig));
    eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { kubeconfig: [] })), 'invalid_input', 'non-object kubeconfig rejected');
    eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { current_context: 'edit-ctx-1', kubeconfig: badStructured })), 'invalid_input', 'cannot combine current_context and kubeconfig');
    const missingRef = JSON.parse(JSON.stringify(badStructured));
    missingRef.contexts[0].context.cluster = 'ghost-cluster';
    eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { kubeconfig: missingRef })), 'invalid_input', 'dangling cluster reference rejected');
    const missingUserRef = JSON.parse(JSON.stringify(badStructured));
    missingUserRef.contexts[1].context.user = 'ghost-user';
    eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { kubeconfig: missingUserRef })), 'invalid_input', 'dangling user reference rejected');
    const dupCluster = JSON.parse(JSON.stringify(badStructured));
    dupCluster.clusters[1].name = dupCluster.clusters[0].name;
    eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { kubeconfig: dupCluster })), 'invalid_input', 'duplicate cluster names rejected');
    const badTypes = JSON.parse(JSON.stringify(badStructured));
    badTypes.clusters[0].cluster['insecure-skip-tls-verify'] = 'yes';
    eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { kubeconfig: badTypes })), 'invalid_input', 'invalid boolean field rejected');
    const badToken = JSON.parse(JSON.stringify(badStructured));
    badToken.users[0].user.token = 12345;
    eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { kubeconfig: badToken })), 'invalid_input', 'invalid token type rejected');
    const emptyCurrent = JSON.parse(JSON.stringify(badStructured));
    emptyCurrent['current-context'] = '';
    eq(errCode(await api('PATCH', `/kube/configs/${entry.id}`, { kubeconfig: emptyCurrent })), 'invalid_input', 'empty current-context rejected');
    const afterBad = data(await api('GET', `/kube/configs/${entry.id}`)).kubeconfig;
    eq(afterBad.current_context, undefined, 'detail top-level does not nest metadata');
    eq(afterBad['current-context'], 'edit-ctx-3', 'failed structured edits leave stored kubeconfig intact');
    eq(afterBad.users[0].user.token, 'E2E_EDIT_SECRET_ONE', 'failed structured edits leave credentials intact');

    // JSON kubeconfig keeps JSON format after structured edits.
    fs.writeFileSync(
      path.join(kubeDir, 'edit-entry.json'),
      JSON.stringify({
        apiVersion: 'v1',
        kind: 'Config',
        'current-context': 'jctx',
        clusters: [{ name: 'jc', cluster: { server: 'https://10.66.1.1:6443' } }],
        contexts: [{ name: 'jctx', context: { cluster: 'jc', user: 'ju' } }],
        users: [{ name: 'ju', user: { token: 'E2E_JSON_SECRET' } }],
      }),
    );
    const jsonEntry = data(await api('POST', '/kube/configs/import', { filenames: ['edit-entry.json'] })).imported[0];
    const jsonDetail = data(await api('GET', `/kube/configs/${jsonEntry.id}`));
    eq(jsonDetail.format, 'json', 'JSON kubeconfig detail reports json format');
    const jsonEdited = JSON.parse(JSON.stringify(jsonDetail.kubeconfig));
    jsonEdited.clusters[0].cluster.server = 'https://10.66.1.2:6443';
    jsonEdited.users[0].user.token = 'E2E_JSON_SECRET_UPDATED';
    const jsonPatched = data(await api('PATCH', `/kube/configs/${jsonEntry.id}`, { kubeconfig: jsonEdited })).config;
    eq(jsonPatched.server, 'https://10.66.1.2:6443', 'JSON structured edit updates server');
    const jsonExp = data(await api('POST', `/kube/configs/${jsonEntry.id}/export`, { filename: 'edit-entry-json-out.json' }));
    const jsonOut = JSON.parse(fs.readFileSync(path.join(kubeDir, 'edit-entry-json-out.json'), 'utf8'));
    eq(jsonOut.clusters[0].cluster.server, 'https://10.66.1.2:6443', 'JSON export keeps JSON format and edits');
    eq(jsonOut.users[0].user.token, 'E2E_JSON_SECRET_UPDATED', 'JSON export contains updated token');
    check(!jsonExp.unchanged, 'JSON structured edit marks export changed');
    data(await api('DELETE', `/kube/configs/${jsonEntry.id}`));
    fs.rmSync(path.join(kubeDir, 'edit-entry.json'), { force: true });
    fs.rmSync(path.join(kubeDir, 'edit-entry-json-out.json'), { force: true });

    // Cleanup.
    check(!JSON.stringify(data(await api('GET', '/kube/configs'))).includes('E2E_EDIT_SECRET_ONE'), 'kube config list never leaks credentials');
    data(await api('DELETE', `/kube/configs/${entry.id}`));
    data(await api('DELETE', `/hosts/${tempJump.id}`));
    fs.rmSync(path.join(kubeDir, 'edit-entry.yaml'), { force: true });
    fs.rmSync(path.join(kubeDir, 'edit-entry-out.yaml'), { force: true });
    fs.rmSync(path.join(kubeDir, 'edit-entry-structured.yaml'), { force: true });
  }

  // -------------------------------------------------------------------------
  step('MCP requester fingerprint auto authorization rules');
  {
    const autoClient = 'auto-e2e-agent';
    const autoFp = 'SECRET_AUTO_FP_E2E_0001';
    const otherFp = 'SECRET_AUTO_FP_E2E_0002';
    const boot = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: autoClient, client_version: '1.0', fingerprint: autoFp, commands: ['list_hosts'], duration_seconds: 600 } }));
    eq(boot.status, 'pending', 'auto rule first request starts pending');
    check(!JSON.stringify(boot).includes(autoFp), 'auth request response never exposes fingerprint');
    eq('fingerprint' in boot, false, 'auth request response has no fingerprint field');
    const approved = data(await api('POST', `/mcp/requests/${boot.request_id}/approve`, { ttl_seconds: 600, auto_approve: true, auto_approve_seconds: 600, auto_approve_allow_low_risk: true, auto_approve_allow_high_risk: true }));
    check(Boolean(approved.auto_rule && approved.auto_rule.id.startsWith('arule_')), 'approve returns auto rule');
    eq(approved.auto_rule.client_name, autoClient, 'auto rule client name');
    eq(approved.auto_rule.client_version, '1.0', 'auto rule client version');
    eq(approved.auto_rule.allow_low_risk, true, 'auto rule stores low-risk filter');
    eq(approved.auto_rule.allow_high_risk, true, 'auto rule stores high-risk filter');
    eq(approved.auto_rule.expires_at - approved.auto_rule.created_at, 600, 'auto rule window matches');
    check(!JSON.stringify(approved).includes(autoFp), 'approve response / rule never expose fingerprint');
    check(!('fingerprint' in approved.auto_rule) && !JSON.stringify(approved.auto_rule).includes('fingerprint'), 'auto rule JSON has no fingerprint field');
    const rules1 = data(await api('GET', '/mcp/auto-rules')).rules;
    check(rules1.some((r) => r.id === approved.auto_rule.id && r.client_name === autoClient), 'auto rule listed for UI management');
    check(!JSON.stringify(rules1).includes(approved.grant.token), 'auto rule list never leaks tokens');
    check(!JSON.stringify(rules1).includes(autoFp), 'auto rule list never exposes fingerprint');
    const pendingAfterBoot = data(await api('GET', '/mcp/requests')).requests;
    check(!JSON.stringify(pendingAfterBoot).includes(autoFp), 'pending request list never exposes fingerprint');

    // Same fingerprint is auto-approved immediately with the new command list.
    const auto2 = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: autoClient, client_version: '1.0', fingerprint: autoFp, commands: ['list_kube_configs'], duration_seconds: 300 } }));
    eq(auto2.status, 'approved', 'same-fingerprint request auto-approved');
    eq(auto2.auto_approved, true, 'auto-approved flag returned');
    check(/^kmcp_/.test(auto2.token || ''), 'auto-approved request returns token directly');
    eq(auto2.auto_rule_id, approved.auto_rule.id, 'auto-approved request references rule');
    check(!JSON.stringify(auto2).includes(autoFp), 'auto-approved response never exposes fingerprint');
    eq(data(await api('GET', '/mcp/requests')).requests.some((r) => r.client_name === autoClient), false, 'auto-approved request not queued for popup');
    const autoPoll = data(await mcpRaw('GET', `/mcp/auth/status?request_id=${auto2.request_id}&poll_secret=${auto2.poll_secret}`, { auth: false }));
    eq(autoPoll.status, 'approved', 'auto-approved request status poll approved');
    eq(autoPoll.token, auto2.token, 'auto-approved status poll returns token');
    check(!JSON.stringify(autoPoll).includes(autoFp), 'status poll never exposes fingerprint');
    const autoTools = await mcpRaw('POST', '/mcp', { auth: false, body: { jsonrpc: '2.0', id: 12, method: 'tools/list' }, headers: { Authorization: `Bearer ${auto2.token}` } });
    eq(JSON.stringify(autoTools.json.result.tools.map((t) => t.name)), JSON.stringify(['list_kube_configs']), 'auto-approved grant uses new command list');
    check(!JSON.stringify(data(await api('GET', '/mcp/grants'))).includes(autoFp), 'grant list never exposes fingerprint');

    // Same fingerprint with different client name/version is still auto-approved, but auto-grant TTL is capped at 24h.
    const sameFpRenamed = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'auto-e2e-renamed', client_version: '9.9', fingerprint: autoFp, commands: ['list_hosts'], duration_seconds: 7 * 86400 } }));
    eq(sameFpRenamed.status, 'approved', 'same fingerprint with renamed client auto-approved');
    eq(sameFpRenamed.auto_approved, true, 'renamed client auto-approved flag');
    eq(sameFpRenamed.auto_rule_id, approved.auto_rule.id, 'renamed client matches same fingerprint rule');
    eq(sameFpRenamed.duration_seconds, 86400, 'fingerprint auto-grant TTL capped at 24h');
    eq(sameFpRenamed.requested_duration_seconds, 7 * 86400, 'requested duration reported separately when capped');
    check(!JSON.stringify(sameFpRenamed).includes(autoFp), 'capped auto-approved response never exposes fingerprint');
    const renamedGrant = data(await api('GET', '/mcp/grants')).grants.find((g) => g.client_name === 'auto-e2e-renamed');
    check(Boolean(renamedGrant), 'renamed client grant created');
    eq(renamedGrant.duration_seconds, 86400, 'grant record TTL capped at 24h');

    // Different fingerprint (even same client name/version) is not auto-approved and requires popup.
    const diffFp = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: autoClient, client_version: '1.0', fingerprint: otherFp, commands: ['list_hosts'], duration_seconds: 600 } }));
    eq(diffFp.status, 'pending', 'different fingerprint is not auto-approved');
    check(!diffFp.token, 'pending request has no token');
    check(!JSON.stringify(diffFp).includes(otherFp), 'pending response never exposes fingerprint');
    data(await api('POST', `/mcp/requests/${diffFp.request_id}/deny`, {}));

    // Unauthenticated initialize with the same fingerprint auto-approves immediately (no popup wait).
    const initAuto = await mcpRaw('POST', '/mcp', { auth: false, body: { jsonrpc: '2.0', id: 11, method: 'initialize', params: { protocolVersion: '2025-03-26', clientInfo: { name: 'auto-init-renamed', version: '2.0' }, commands: ['list_hosts'], duration_seconds: 600, fingerprint: autoFp } } });
    eq(initAuto.status, 200, 'auto-approved initialize returns 200 without popup');
    check(/^kmcp_/.test(initAuto.headers.get('mcp-session-id') || ''), 'auto-approved initialize returns token header');
    eq(data(await api('GET', '/mcp/requests')).requests.length, 0, 'auto-approved initialize creates no pending popup request');
    check(!initAuto.text.includes(autoFp), 'initialize response never exposes fingerprint');

    // initialize without fingerprint is rejected (fails before popup).
    const initNoFp = await mcpRaw('POST', '/mcp', { auth: false, body: { jsonrpc: '2.0', id: 13, method: 'initialize', params: { protocolVersion: '2025-03-26', clientInfo: { name: 'init-no-fp', version: '1.0' }, commands: ['list_hosts'], duration_seconds: 600 } } });
    eq(initNoFp.status, 400, 'initialize without fingerprint rejected');
    eq(initNoFp.json.error?.code, -32602, 'initialize without fingerprint JSON-RPC code');
    check((initNoFp.json.error?.message || '').includes('fingerprint'), 'initialize missing fingerprint error mentions fingerprint');

    // Auto-approve parameters validation on approval (max 24h).
    const valReq = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'auto-validation-agent', fingerprint: 'auto-validation-fp-0001', commands: ['list_hosts'], duration_seconds: 600 } }));
    eq(errCode(await api('POST', `/mcp/requests/${valReq.request_id}/approve`, { auto_approve: true })), 'invalid_input', 'auto approve requires auto_approve_seconds');
    eq(errCode(await api('POST', `/mcp/requests/${valReq.request_id}/approve`, { auto_approve: true, auto_approve_seconds: 10 })), 'invalid_input', 'auto approve rejects too-short window');
    eq(errCode(await api('POST', `/mcp/requests/${valReq.request_id}/approve`, { auto_approve: true, auto_approve_seconds: 86401 })), 'invalid_input', 'auto approve rejects window over 24h');
    eq(errCode(await api('POST', `/mcp/requests/${valReq.request_id}/approve`, { auto_approve: true, auto_approve_seconds: 2 * 86400 })), 'invalid_input', 'auto approve rejects 2-day window');
    eq(errCode(await api('POST', `/mcp/requests/${valReq.request_id}/approve`, { auto_approve: 'yes' })), 'invalid_input', 'auto approve rejects non-boolean');
    eq(errCode(await api('POST', `/mcp/requests/${valReq.request_id}/approve`, { auto_approve: true, auto_approve_seconds: 600, auto_approve_allow_low_risk: 'yes' })), 'invalid_input', 'auto approve rejects non-boolean low-risk switch');
    eq(errCode(await api('POST', `/mcp/requests/${valReq.request_id}/approve`, { auto_approve: true, auto_approve_seconds: 600, auto_approve_allow_high_risk: 1 })), 'invalid_input', 'auto approve rejects non-boolean high-risk switch');
    data(await api('POST', `/mcp/requests/${valReq.request_id}/deny`, {}));

    // Auto-approval risk filter switches (low-risk on / high-risk off, then reverse), with AI skipped when disabled.
    {
      const filterFp = 'SECRET_AUTO_FILTER_FP_0003';
      const fSeed = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'filter-agent', fingerprint: filterFp, commands: ['list_hosts'], duration_seconds: 600 } }));
      const fRule = data(await api('POST', `/mcp/requests/${fSeed.request_id}/approve`, { ttl_seconds: 600, auto_approve: true, auto_approve_seconds: 600, auto_approve_allow_low_risk: true, auto_approve_allow_high_risk: false })).auto_rule;
      eq(fRule.allow_low_risk, true, 'filter rule low-risk switch on');
      eq(fRule.allow_high_risk, false, 'filter rule high-risk switch off');
      const fLow = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'filter-agent', fingerprint: filterFp, commands: ['list_hosts'], duration_seconds: 300 } }));
      eq(fLow.status, 'approved', 'low-risk request auto-approved by low-risk switch');
      eq(fLow.auto_approved, true, 'low-risk auto-approved flag');
      eq(fLow.auto_approval_risk_level, 'low', 'low-risk auto-approval risk level');
      const fMed = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'filter-agent', fingerprint: filterFp, commands: ['list_hosts'], duration_seconds: 2 * 86400 } }));
      eq(fMed.status, 'pending', 'medium-risk request not auto-approved when high-risk switch off');
      eq(fMed.auto_approval_blocked_by_filter, true, 'medium-risk filter block flagged');
      eq(fMed.auto_approval_risk_level, 'medium', 'medium-risk effective level reported');
      data(await api('POST', `/mcp/requests/${fMed.request_id}/deny`, {}));
      const fHigh = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'filter-agent', fingerprint: filterFp, commands: ['list_hosts'], duration_seconds: 7 * 86400 } }));
      eq(fHigh.status, 'pending', 'high-risk request not auto-approved when high-risk switch off');
      eq(fHigh.auto_approval_blocked_by_filter, true, 'high-risk filter block flagged');
      eq(fHigh.auto_approval_risk_level, 'high', 'high-risk effective level reported');
      data(await api('POST', `/mcp/requests/${fHigh.request_id}/deny`, {}));
      data(await api('DELETE', `/mcp/auto-rules/${fRule.id}`));
      const fSeed2 = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'filter-agent', fingerprint: filterFp, commands: ['list_hosts'], duration_seconds: 600 } }));
      const fRule2 = data(await api('POST', `/mcp/requests/${fSeed2.request_id}/approve`, { ttl_seconds: 600, auto_approve: true, auto_approve_seconds: 600, auto_approve_allow_low_risk: false, auto_approve_allow_high_risk: true })).auto_rule;
      eq(fRule2.allow_low_risk, false, 'updated filter rule low-risk switch off');
      eq(fRule2.allow_high_risk, true, 'updated filter rule high-risk switch on');
      const fLow2 = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'filter-agent', fingerprint: filterFp, commands: ['list_hosts'], duration_seconds: 300 } }));
      eq(fLow2.status, 'pending', 'low-risk request held when low-risk switch off');
      eq(fLow2.auto_approval_blocked_by_filter, true, 'low-risk filter block flagged');
      data(await api('POST', `/mcp/requests/${fLow2.request_id}/deny`, {}));
      const fHigh2 = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'filter-agent', fingerprint: filterFp, commands: ['list_hosts'], duration_seconds: 7 * 86400 } }));
      eq(fHigh2.status, 'approved', 'high-risk request auto-approved when high-risk switch on');
      eq(fHigh2.auto_approved, true, 'high-risk auto-approved flag');
      eq(fHigh2.duration_seconds, 86400, 'high-risk auto-approved TTL capped at 24h');
      eq(fHigh2.auto_approval_risk_level, 'high', 'high-risk auto-approval risk level');
      data(await api('DELETE', `/mcp/auto-rules/${fRule2.id}`));
      for (const g of data(await api('GET', '/mcp/grants')).grants) {
        if (g.client_name === 'filter-agent') data(await api('DELETE', `/mcp/grants/${g.id}`));
      }
    }

    // Queue cleanup: approving with a new auto rule auto-approves queued requests with the same fingerprint.
    {
      const qFp = 'SECRET_AUTO_QUEUE_FP_0004';
      const qA = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'queue-agent', fingerprint: qFp, commands: ['list_hosts'], duration_seconds: 600 } }));
      const qB = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'queue-agent', fingerprint: qFp, commands: ['list_hosts'], duration_seconds: 300 } }));
      eq(qA.status, 'pending', 'queue seed request A pending');
      eq(qB.status, 'pending', 'queue request B pending before rule');
      eq(data(await api('GET', '/mcp/requests')).requests.filter((r) => r.client_name === 'queue-agent').length, 2, 'two queued requests visible');
      const qApprove = data(await api('POST', `/mcp/requests/${qA.request_id}/approve`, { ttl_seconds: 600, auto_approve: true, auto_approve_seconds: 600, auto_approve_allow_low_risk: true, auto_approve_allow_high_risk: false }));
      eq(qApprove.auto_approved_queued, 1, 'approve reports queued auto-approved count');
      eq(data(await api('GET', '/mcp/requests')).requests.filter((r) => r.client_name === 'queue-agent').length, 0, 'queued matching request cleaned after approval');
      const qPoll = data(await mcpRaw('GET', `/mcp/auth/status?request_id=${qB.request_id}&poll_secret=${qB.poll_secret}`, { auth: false }));
      eq(qPoll.status, 'approved', 'queued request auto-approved under new rule');
      check(/^kmcp_/.test(qPoll.token || ''), 'queued auto-approved request returns token');
      data(await api('DELETE', `/mcp/auto-rules/${qApprove.auto_rule.id}`));
      for (const g of data(await api('GET', '/mcp/grants')).grants) {
        if (g.client_name === 'queue-agent') data(await api('DELETE', `/mcp/grants/${g.id}`));
      }
    }

    // Revoke rule -> same fingerprint returns to pending popup flow.
    eq(data(await api('DELETE', `/mcp/auto-rules/${approved.auto_rule.id}`)).revoked, true, 'auto rule revoked');
    eq(data(await api('GET', '/mcp/auto-rules')).rules.length, 0, 'auto rule removed from list');
    eq((await api('DELETE', `/mcp/auto-rules/${approved.auto_rule.id}`)).status, 404, 'revoking missing auto rule -> 404');
    const afterRevoke = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: autoClient, client_version: '1.0', fingerprint: autoFp, commands: ['list_hosts'], duration_seconds: 600 } }));
    eq(afterRevoke.status, 'pending', 'request pending again after rule revoke');
    data(await api('POST', `/mcp/requests/${afterRevoke.request_id}/deny`, {}));
    // cleanup grants created by auto rule
    for (const g of data(await api('GET', '/mcp/grants')).grants) {
      if (g.client_name.startsWith('auto')) data(await api('DELETE', `/mcp/grants/${g.id}`));
    }
    check(!JSON.stringify(data(await api('GET', '/audit?limit=300'))).includes(autoFp), 'audit log never contains requester fingerprint');
    check(!JSON.stringify(data(await api('GET', '/audit?limit=300'))).includes(otherFp), 'audit log never contains other fingerprint');
    globalThis.__sawMcpAutoAudit = true;
    globalThis.__mcpFingerprints = [autoFp, otherFp];
  }

  // -------------------------------------------------------------------------
  step('MCP authorization risk hints');
  {
    fs.mkdirSync(kubeDir, { recursive: true });
    const riskKubeFile = 'risk-e2e.yaml';
    const riskKubeContent =
      'apiVersion: v1\n' +
      'kind: Config\n' +
      'current-context: risk-ctx\n' +
      'clusters:\n' +
      '- name: risk-cluster\n' +
      '  cluster:\n' +
      '    server: https://10.77.0.1:6443\n' +
      'contexts:\n' +
      '- name: risk-ctx\n' +
      '  context:\n' +
      '    cluster: risk-cluster\n' +
      '    user: risk-user\n' +
      'users:\n' +
      '- name: risk-user\n' +
      '  user:\n' +
      '    token: E2E_RISK_SECRET_TOKEN\n';
    fs.writeFileSync(path.join(kubeDir, riskKubeFile), riskKubeContent);
    const riskKube = data(await api('POST', '/kube/configs/import', { filenames: [riskKubeFile] })).imported[0];
    check(Boolean(riskKube), 'risk fixture kubeconfig imported');
    const hasRiskReason = (risk, code, index) =>
      (risk?.reasons ?? []).some((r) => r.code === code && (index === undefined || r.command_index === index));

    const lowReq = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'risk-low-agent', commands: ['list_hosts'], duration_seconds: 600 } }));
    eq(lowReq.risk.level, 'low', 'read-only request risk level low');
    eq(lowReq.risk.high_count, 0, 'read-only request has no high risk reasons');
    eq(lowReq.risk.reasons.length, 0, 'read-only request has no risk reasons');
    check(lowReq.risk.summary.includes('未发现明显高风险'), 'low-risk summary text');
    const lowPending = data(await api('GET', '/mcp/requests')).requests.find((r) => r.id === lowReq.request_id);
    eq(lowPending.risk.level, 'low', 'pending list carries low risk assessment');
    data(await api('POST', `/mcp/requests/${lowReq.request_id}/deny`, {}));

    const riskyCommands = [
      { tool: 'ssh_exec', host_id: host1.id, command: 'rm -rf /', sudo: false },
      { tool: 'ssh_exec', host_id: host1.id, command: 'systemctl restart sshd', sudo: true },
      { tool: 'kubectl', config_id: riskKube.id, args: ['delete', 'namespace', 'prod'] },
      { tool: 'kubectl', config_id: riskKube.id, args: ['apply', '-f', 'deploy.yaml'] },
    ];
    const highReq = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'risk-high-agent', commands: riskyCommands, duration_seconds: 7 * 86400 } }));
    eq(highReq.risk.level, 'high', 'risky request risk level high');
    check(highReq.risk.high_count >= 4, 'risky request reports multiple high risk items');
    check(highReq.risk.medium_count >= 2, 'risky request reports medium risk items');
    check(hasRiskReason(highReq.risk, 'critical_delete', 0), 'rm -rf / flagged as critical delete on command #1');
    check(hasRiskReason(highReq.risk, 'sudo', 1), 'sudo command flagged on command #2');
    check(hasRiskReason(highReq.risk, 'service_change', 1), 'systemctl restart flagged as service change');
    check(hasRiskReason(highReq.risk, 'kubectl_delete', 2), 'kubectl delete namespace flagged high risk');
    check(hasRiskReason(highReq.risk, 'kubectl_mutate', 3), 'kubectl apply flagged as cluster mutation');
    check(hasRiskReason(highReq.risk, 'duration_7d'), '7-day duration flagged high risk');
    const highPending = data(await api('GET', '/mcp/requests')).requests.find((r) => r.id === highReq.request_id);
    eq(highPending.risk.level, 'high', 'pending list carries high risk assessment');
    check(hasRiskReason(highPending.risk, 'critical_delete', 0), 'pending list reason includes command index');
    check(JSON.stringify(highReq.risk.reasons).includes('高风险') || highReq.risk.summary.includes('高风险'), 'risk texts are human readable');
    const highApproved = data(await api('POST', `/mcp/requests/${highReq.request_id}/approve`, { ttl_seconds: 900 }));
    eq(highApproved.grant.risk.level, 'high', 'approved grant keeps command risk assessment');
    const grantHigh = data(await api('GET', '/mcp/grants')).grants.find((g) => g.id === highApproved.grant.id);
    eq(grantHigh.risk.level, 'high', 'grant list carries risk assessment for high-risk commands');
    check(!hasRiskReason(grantHigh.risk, 'duration_7d'), 'shortened grant TTL drops long-duration reason');
    data(await api('DELETE', `/mcp/grants/${highApproved.grant.id}`));

    const mediumCommands = [
      { tool: 'kubectl', config_id: riskKube.id, args: ['apply', '-f', 'deploy.yaml'] },
      { tool: 'ssh_exec', host_id: host1.id, command: 'kill -9 1234', sudo: false },
    ];
    const mediumReq = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'risk-medium-agent', commands: mediumCommands, duration_seconds: 2 * 86400 } }));
    eq(mediumReq.risk.level, 'medium', 'medium-risk request risk level medium');
    eq(mediumReq.risk.high_count, 0, 'medium-risk request has no high risk items');
    check(hasRiskReason(mediumReq.risk, 'kubectl_mutate', 0), 'medium request flagged kubectl mutation');
    check(hasRiskReason(mediumReq.risk, 'kill_force', 1), 'medium request flagged kill -9');
    check(hasRiskReason(mediumReq.risk, 'duration_long'), 'medium request flagged long duration');
    data(await api('POST', `/mcp/requests/${mediumReq.request_id}/deny`, {}));

    data(await api('DELETE', `/kube/configs/${riskKube.id}`));
    fs.rmSync(path.join(kubeDir, riskKubeFile), { force: true });
  }

  // -------------------------------------------------------------------------
  step('UI-only lock, auto-lock settings & biometric unlock guards');
  {
    const st0 = data(await api('GET', '/status'));
    eq(st0.unlocked, true, 'vault unlocked before UI lock test');
    eq(st0.ui_locked, false, 'ui_locked false initially');
    check(typeof st0.auto_lock_seconds === 'number', 'status exposes auto_lock_seconds');
    check(typeof st0.biometric_available === 'boolean', 'status exposes biometric_available');
    eq(errCode(await api('PUT', '/ui/settings', {})), 'invalid_input', 'auto-lock settings requires auto_lock_seconds');
    eq(errCode(await api('PUT', '/ui/settings', { auto_lock_seconds: '60' })), 'invalid_input', 'auto-lock rejects non-integer');
    eq(errCode(await api('PUT', '/ui/settings', { auto_lock_seconds: -1 })), 'invalid_input', 'auto-lock rejects negative');
    eq(errCode(await api('PUT', '/ui/settings', { auto_lock_seconds: 90000 })), 'invalid_input', 'auto-lock rejects over 24h');
    eq(data(await api('PUT', '/ui/settings', { auto_lock_seconds: 120 })).auto_lock_seconds, 120, 'auto-lock setting saved');
    eq(data(await api('PUT', '/ui/settings', { auto_lock_seconds: 0 })).auto_lock_seconds, 0, 'auto-lock can be disabled');
    eq(data(await api('PUT', '/ui/settings', { auto_lock_seconds: 60 })).auto_lock_seconds, 60, 'auto-lock custom seconds saved');

    // Create an authorized MCP grant before locking the UI.
    const lockReq = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'ui-lock-agent', commands: ['list_hosts'], duration_seconds: 600 } }));
    const lockGrant = data(await api('POST', `/mcp/requests/${lockReq.request_id}/approve`, {}));
    const lockTok = lockGrant.grant.token;
    const mcpPostLock = (body) => mcpRaw('POST', '/mcp', { auth: false, body, headers: { Authorization: `Bearer ${lockTok}` } });
    eq((await mcpPostLock({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_hosts', arguments: {} } })).json.result.isError, false, 'MCP call works before UI lock');

    // Seed a fingerprint auto-approval rule to verify locked UI requests are auto-approved when allowed.
    const lockAutoFp = 'UI_LOCK_AUTO_FP_0001';
    const lockAutoSeed = data(await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'ui-lock-auto', client_version: '1.0', fingerprint: lockAutoFp, commands: ['list_hosts'], duration_seconds: 600 } }));
    const lockAutoRule = data(await api('POST', `/mcp/requests/${lockAutoSeed.request_id}/approve`, { ttl_seconds: 600, auto_approve: true, auto_approve_seconds: 600 })).auto_rule;
    check(Boolean(lockAutoRule && lockAutoRule.id), 'locked-UI auto approval rule seeded');

    const lockedSt = data(await api('POST', '/ui/lock', {}));
    eq(lockedSt.unlocked, true, 'UI lock keeps vault unlocked');
    eq(lockedSt.ui_locked, true, 'status reports ui_locked');
    const keysLocked = await api('GET', '/keys');
    eq(keysLocked.status, 423, 'UI lock blocks normal UI APIs');
    eq(errCode(keysLocked), 'ui_locked', 'UI lock error code');
    eq((await api('PUT', '/ui/settings', { auto_lock_seconds: 300 })).status, 423, 'UI lock blocks settings changes');
    eq((await api('GET', '/mcp/requests')).status, 423, 'UI lock blocks MCP management APIs');
    const stLocked = await api('GET', '/status');
    eq(stLocked.status, 200, 'status stays available while UI locked');
    eq(data(stLocked).ui_locked, true, 'locked status payload');
    eq((await raw('GET', '/api/status', { auth: false })).status, 401, 'status still requires UI token while locked');

    // Already-authorized MCP calls are unaffected by the UI lock.
    const mcpDuring = await mcpPostLock({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_hosts', arguments: {} } });
    eq(mcpDuring.status, 200, 'authorized MCP call accepted while UI locked');
    eq(mcpDuring.json.result.isError, false, 'authorized MCP call succeeds while UI locked');
    const mcpToolsDuring = await mcpPostLock({ jsonrpc: '2.0', id: 3, method: 'tools/list' });
    check(mcpToolsDuring.json.result.tools.some((t) => t.name === 'list_hosts'), 'MCP tools/list works while UI locked');
    eq((await mcpPostLock({ jsonrpc: '2.0', id: 4, method: 'ping' })).status, 200, 'MCP ping works while UI locked');

    // Locked UI is not exposed to agents: unmatched requests are denied, matching fingerprint auto-approves directly.
    const newReqLocked = await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'blocked-agent', fingerprint: 'blocked-ui-fp-0001', commands: ['list_hosts'], duration_seconds: 600 } });
    eq(newReqLocked.status, 403, 'unmatched MCP auth request denied while UI locked');
    eq(errCode(newReqLocked), 'denied', 'locked UI MCP auth denial code');
    check(!newReqLocked.text.includes('锁定') && !newReqLocked.text.toLowerCase().includes('locked') && !newReqLocked.text.includes('ui_locked'), 'locked UI denial does not expose lock state');
    const initLocked = await mcpRaw('POST', '/mcp', { auth: false, body: { jsonrpc: '2.0', id: 5, method: 'initialize', params: { commands: ['list_hosts'], duration_seconds: 600, fingerprint: 'blocked-init-ui-fp-0001' } } });
    eq(initLocked.status, 403, 'unmatched initialize denied while UI locked');
    eq(initLocked.json.error?.code, -32003, 'locked UI initialize denial JSON-RPC code');
    check(!initLocked.text.includes('锁定') && !initLocked.text.toLowerCase().includes('locked') && !initLocked.text.includes('ui_locked'), 'locked UI initialize denial does not expose lock state');
    const autoLockedReq = await mcpRaw('POST', '/mcp/auth/request', { auth: false, body: { client_name: 'ui-lock-auto', client_version: '2.0', fingerprint: lockAutoFp, commands: ['list_hosts'], duration_seconds: 300 } });
    eq(autoLockedReq.status, 200, 'matching fingerprint auto-approved while UI locked');
    eq(autoLockedReq.json.ok, true, 'locked auto-approved envelope ok');
    eq(autoLockedReq.json.data.status, 'approved', 'locked auto-approved status');
    eq(autoLockedReq.json.data.auto_approved, true, 'locked auto-approved flag');
    eq(autoLockedReq.json.data.auto_rule_id, lockAutoRule.id, 'locked auto-approved references rule');
    check(/^kmcp_/.test(autoLockedReq.json.data.token || ''), 'locked auto-approved returns token');
    check(!autoLockedReq.text.includes('锁定') && !autoLockedReq.text.toLowerCase().includes('locked') && !autoLockedReq.text.includes('ui_locked'), 'locked auto-approval response does not expose lock state');
    const autoLockedTools = await mcpRaw('POST', '/mcp', { auth: false, body: { jsonrpc: '2.0', id: 51, method: 'tools/list' }, headers: { Authorization: `Bearer ${autoLockedReq.json.data.token}` } });
    eq(autoLockedTools.status, 200, 'locked auto-approved token usable while UI locked');
    check(autoLockedTools.json.result.tools.some((t) => t.name === 'list_hosts'), 'locked auto-approved token tools/list works');
    const initAutoLocked = await mcpRaw('POST', '/mcp', { auth: false, body: { jsonrpc: '2.0', id: 52, method: 'initialize', params: { protocolVersion: '2025-03-26', clientInfo: { name: 'ui-lock-auto-init', version: '3.0' }, commands: ['list_hosts'], duration_seconds: 300, fingerprint: lockAutoFp } } });
    eq(initAutoLocked.status, 200, 'matching fingerprint initialize auto-approved while UI locked');
    check(/^kmcp_/.test(initAutoLocked.headers.get('mcp-session-id') || ''), 'locked auto-approved initialize returns token');
    check(!initAutoLocked.text.includes('锁定') && !initAutoLocked.text.toLowerCase().includes('locked') && !initAutoLocked.text.includes('ui_locked'), 'locked auto-approved initialize does not expose lock state');

    // Unlock with master password.
    eq(errCode(await api('POST', '/ui/unlock', { password: 'wrong-password' })), 'bad_password', 'wrong password rejected on UI unlock');
    eq((await api('GET', '/keys')).status, 423, 'still UI locked after wrong password');
    const uiUnlocked = data(await api('POST', '/ui/unlock', { password: 'e2e-master-pass-2' }));
    eq(uiUnlocked.unlocked, true, 'UI unlock keeps vault unlocked');
    eq(uiUnlocked.ui_locked, false, 'UI unlock clears ui_locked');
    eq((await api('GET', '/keys')).status, 200, 'UI APIs work again after UI unlock');
    eq(data(await api('GET', '/mcp/grants')).grants.some((g) => g.id === lockGrant.grant.id), true, 'MCP grant survives UI unlock');
    eq(errCode(await api('POST', '/ui/unlock-biometric', {})), 'invalid_state', 'biometric unlock requires locked UI');

    // Full vault lock from the UI lock screen revokes MCP grants and clears both states.
    data(await api('POST', '/ui/lock'));
    const fullLock = data(await api('POST', '/vault/lock', {}));
    eq(fullLock.unlocked, false, 'full vault lock clears unlocked');
    eq(fullLock.ui_locked, false, 'full vault lock clears ui_locked');
    eq((await mcpPostLock({ jsonrpc: '2.0', id: 6, method: 'ping' })).status, 401, 'full vault lock revokes MCP tokens');
    data(await api('POST', '/vault/unlock', { password: 'e2e-master-pass-2' }));
    data(await api('PUT', '/ui/settings', { auto_lock_seconds: 900 }));
    globalThis.__sawUiLockAudit = true;
  }

  // -------------------------------------------------------------------------
  step('fixed MCP port option');
  {
    const probePort = await freePort();
    const child = spawn(
      binary,
      ['--no-gui', '--port', '0', '--mcp-port', String(probePort), '--data-dir', path.join(tmp, 'mcp-fixed-data'), '--ssh-dir', path.join(tmp, 'mcp-fixed-ssh'), '--kube-dir', path.join(tmp, 'mcp-fixed-kube'), '--kdf-iterations', '1000'],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );
    let out = '';
    try {
      const info = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`fixed MCP child did not start:\n${out}`)), 8000);
        child.stdout.on('data', (d) => {
          out += d.toString();
          const m = out.match(/^KEYMAKER_MCP_URL=(.+)$/m);
          const u = out.match(/^KEYMAKER_URL=(.+)$/m);
          if (m && u) {
            clearTimeout(timer);
            resolve({ mcpUrl: m[1].trim(), url: u[1].trim() });
          }
        });
        child.on('exit', (code) => {
          clearTimeout(timer);
          reject(new Error(`fixed MCP child exited ${code}:\n${out}`));
        });
      });
      eq(new URL(info.mcpUrl).port, String(probePort), '--mcp-port binds requested fixed port');
      const mcpResp = await fetch(`${new URL(info.mcpUrl).origin}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      });
      eq(mcpResp.status, 401, 'fixed MCP port serves MCP endpoint');
    } finally {
      child.kill('SIGTERM');
      await new Promise((resolve) => {
        const t = setTimeout(() => {
          child.kill('SIGKILL');
          resolve();
        }, 3000);
        child.on('exit', () => {
          clearTimeout(t);
          resolve();
        });
      });
    }

    const badFlag = await new Promise((resolve) => {
      const p = spawn(binary, ['--no-gui', '--mcp-port', '70000'], { stdio: ['ignore', 'pipe', 'pipe'] });
      let err = '';
      p.stderr.on('data', (d) => { err += d.toString(); });
      p.on('exit', (code) => resolve({ code, err }));
    });
    eq(badFlag.code, 2, '--mcp-port out of range rejected');
    check(badFlag.err.includes('MCP 端口'), '--mcp-port error mentions MCP port');

    const badEnv = await new Promise((resolve) => {
      const p = spawn(binary, ['--no-gui'], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, KEYMAKER_MCP_PORT: 'abc' } });
      let err = '';
      p.stderr.on('data', (d) => { err += d.toString(); });
      p.on('exit', (code) => resolve({ code, err }));
    });
    eq(badEnv.code, 2, 'invalid KEYMAKER_MCP_PORT rejected');
    check(badEnv.err.includes('KEYMAKER_MCP_PORT'), 'invalid env error mentions KEYMAKER_MCP_PORT');

    const blocker = net.createServer();
    await new Promise((resolve) => blocker.listen(0, '127.0.0.1', resolve));
    const busyPort = blocker.address().port;
    try {
      const conflict = await new Promise((resolve) => {
        const p = spawn(
          binary,
          ['--no-gui', '--port', '0', '--mcp-port', String(busyPort), '--data-dir', path.join(tmp, 'mcp-conflict-data'), '--ssh-dir', path.join(tmp, 'mcp-conflict-ssh'), '--kube-dir', path.join(tmp, 'mcp-conflict-kube'), '--kdf-iterations', '1000'],
          { stdio: ['ignore', 'pipe', 'pipe'] },
        );
        let err = '';
        p.stderr.on('data', (d) => { err += d.toString(); });
        const t = setTimeout(() => {
          p.kill('SIGKILL');
          resolve({ code: null, err, timeout: true });
        }, 6000);
        p.on('exit', (code) => {
          clearTimeout(t);
          resolve({ code, err, timeout: false });
        });
      });
      eq(conflict.timeout, false, 'occupied MCP port fails startup promptly');
      eq(conflict.code, 1, 'occupied MCP port exits with failure');
      check(conflict.err.includes('MCP 端口'), 'occupied MCP port error is explicit');
    } finally {
      await new Promise((resolve) => blocker.close(resolve));
    }
  }

  // -------------------------------------------------------------------------
  step('MCP approval persistence across restart');
  {
    const persistDir = path.join(tmp, 'mcp-persist-data');
    const persistSsh = path.join(tmp, 'mcp-persist-ssh');
    const persistKube = path.join(tmp, 'mcp-persist-kube');
    const args = ['--no-gui', '--port', '0', '--mcp-port', '0', '--data-dir', persistDir, '--ssh-dir', persistSsh, '--kube-dir', persistKube, '--kdf-iterations', '1000'];
    const launch = async () => {
      const child = spawn(binary, args, { stdio: ['ignore', 'pipe', 'pipe'] });
      let log = '';
      child.stderr.on('data', (d) => process.stderr.write(d));
      const started = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`persist child did not start:\n${log}`)), 8000);
        child.stdout.on('data', (d) => {
          log += d.toString();
          const m = log.match(/^KEYMAKER_URL=(.+)$/m);
          const mm = log.match(/^KEYMAKER_MCP_URL=(.+)$/m);
          if (m && mm) {
            clearTimeout(timer);
            const u = new URL(m[1].trim());
            resolve({ child, base: u.origin, token: u.searchParams.get('token'), mcpBase: new URL(mm[1].trim()).origin });
          }
        });
        child.on('exit', (code) => { clearTimeout(timer); reject(new Error(`persist child exited ${code}:\n${log}`)); });
      });
      return started;
    };
    const stopChild = (child) => new Promise((resolve) => {
      const t = setTimeout(() => { try { child.kill('SIGKILL'); } catch {} resolve(); }, 3000);
      child.once('exit', () => { clearTimeout(t); resolve(); });
      try { child.kill('SIGTERM'); } catch { clearTimeout(t); resolve(); }
    });
    const call = async (inst, method, pathname, body, { auth = true, mcp = false } = {}) => {
      const origin = mcp ? inst.mcpBase : inst.base;
      const res = await fetch(origin + pathname, {
        method,
        headers: {
          ...(auth ? { 'X-Keymaker-Token': inst.token } : {}),
          ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      let json = null;
      try { json = JSON.parse(text); } catch {}
      return { status: res.status, json, text, headers: res.headers };
    };
    const fpPersist = 'E2E_PERSIST_FINGERPRINT_001';
    let first, second;
    try {
      first = await launch();
      const setup = await call(first, 'POST', '/api/vault/setup', { password: 'persist-master-pass-1' });
      eq(setup.status, 200, 'persist vault setup');
      const req = data(await call(first, 'POST', '/mcp/auth/request', { client_name: 'persist-e2e', client_version: '1.0', fingerprint: fpPersist, commands: ['list_hosts'], duration_seconds: 3600 }, { auth: false, mcp: true }));
      const ap = data(await call(first, 'POST', `/api/mcp/requests/${req.request_id}/approve`, { ttl_seconds: 3600, auto_approve: true, auto_approve_seconds: 900 }));
      const oldToken = ap.grant.token;
      const oldGrantId = ap.grant.id;
      const oldRuleId = ap.auto_rule.id;
      check(/^kmcp_/.test(oldToken), 'persist grant token issued');
      await stopChild(first.child);
      first = null;

      second = await launch();
      const st = data(await call(second, 'GET', '/api/status'));
      eq(st.initialized, true, 'restarted persist vault initialized');
      eq(st.unlocked, false, 'restarted persist vault locked');
      const unlocked = data(await call(second, 'POST', '/api/vault/unlock', { password: 'persist-master-pass-1' }));
      eq(unlocked.unlocked, true, 'restarted persist vault unlocked');
      const grants = data(await call(second, 'GET', '/api/mcp/grants')).grants;
      eq(grants.length, 1, 'persisted grant loaded after restart');
      eq(grants[0].id, oldGrantId, 'persisted grant id preserved');
      eq(grants[0].token, oldToken, 'persisted grant token decryptable after restart');
      const rules = data(await call(second, 'GET', '/api/mcp/auto-rules')).rules;
      eq(rules.length, 1, 'persisted auto rule loaded after restart');
      eq(rules[0].id, oldRuleId, 'persisted auto rule id preserved');
      const reused = await call(second, 'POST', '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }, { auth: false, mcp: true });
      eq(reused.status, 401, 'no token rejected after restart');
      const reusedRes = await fetch(`${second.mcpBase}/mcp`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${oldToken}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }) });
      eq(reusedRes.status, 200, 'old MCP token works after restart');
      const autoReq = data(await call(second, 'POST', '/mcp/auth/request', { client_name: 'persist-e2e-renamed', client_version: '2.0', fingerprint: fpPersist, commands: ['list_hosts'], duration_seconds: 300 }, { auth: false, mcp: true }));
      eq(autoReq.status, 'approved', 'persisted auto rule auto-approves after restart');
      eq(autoReq.auto_approved, true, 'persisted auto-approval marked');
      eq(autoReq.auto_rule_id, oldRuleId, 'persisted auto rule reused by fingerprint');
      check(/^kmcp_/.test(autoReq.token || ''), 'persisted auto rule issues token after restart');
      check(!JSON.stringify(autoReq).includes(fpPersist), 'fingerprint not exposed after restart');
      // Explicit revoke deletes persisted row; full vault lock clears remaining persisted approvals.
      const revoke = data(await call(second, 'DELETE', `/api/mcp/grants/${oldGrantId}`));
      eq(revoke.revoked, true, 'persisted grant revocable after restart');
      const afterLock = await call(second, 'POST', '/api/vault/lock', {});
      eq(afterLock.status, 200, 'vault lock after persistence cleared');
      await stopChild(second.child);
      second = null;
      const third = await launch();
      try {
        data(await call(third, 'POST', '/api/vault/unlock', { password: 'persist-master-pass-1' }));
        eq(data(await call(third, 'GET', '/api/mcp/grants')).grants.length, 0, 'vault lock cleared persisted grants');
        eq(data(await call(third, 'GET', '/api/mcp/auto-rules')).rules.length, 0, 'vault lock cleared persisted auto rules');
      } finally {
        await stopChild(third.child);
      }
    } finally {
      if (first) await stopChild(first.child);
      if (second) await stopChild(second.child);
    }
  }

  // -------------------------------------------------------------------------
  step('SSH connection cancellation');
  {
    const hangSockets = new Set();
    const hangServer = net.createServer((sock) => {
      hangSockets.add(sock);
      sock.on('close', () => hangSockets.delete(sock));
      // Accept TCP but never send an SSH banner so libssh2 handshake blocks until cancelled.
    });
    await new Promise((resolve, reject) => {
      hangServer.once('error', reject);
      hangServer.listen(0, '127.0.0.1', resolve);
    });
    const hangPort = hangServer.address().port;
    try {
      const hangHost = data(await api('POST', '/hosts', {
        name: 'Cancel Hang Host',
        hostname: '127.0.0.1',
        port: hangPort,
        username: 'tester',
        auth_type: 'password',
        password: 'pw',
      })).host;
      const connectId = 'e2e-cancel-connect-0001';
      const connectStarted = Date.now();
      const pendingConnect = api('POST', '/ssh/sessions', { host_id: hangHost.id, connect_id: connectId, cols: 80, rows: 24 });
      await sleep(200);
      const cancelResult = data(await api('POST', '/ssh/sessions/cancel', { connect_id: connectId }));
      eq(cancelResult.cancelled, true, 'cancel endpoint finds in-flight SSH connection');
      const connectRes = await pendingConnect;
      check(Date.now() - connectStarted < 2500, 'cancelled SSH connection returns promptly');
      eq(connectRes.status, 409, 'cancelled SSH connection returns 409');
      eq(errCode(connectRes), 'cancelled', 'cancelled SSH connection error code');
      eq(data(await api('POST', '/ssh/sessions/cancel', { connect_id: 'no-such-connect' })).cancelled, false, 'cancel unknown connection returns false');
      const sessList = data(await api('GET', '/ssh/sessions')).sessions;
      check(!sessList.some((x) => x.host_id === hangHost.id), 'cancelled SSH connection creates no session');
      eq((await api('POST', '/ssh/sessions', { host_id: hangHost.id, connect_id: 'bad id!' })).status, 400, 'invalid connect_id rejected');
      data(await api('DELETE', `/hosts/${hangHost.id}`));
    } finally {
      for (const sock of hangSockets) sock.destroy();
      await new Promise((resolve) => hangServer.close(resolve));
    }
  }

  // -------------------------------------------------------------------------
  step('periodic host liveness probing');
  {
    const timerBanner = net.createServer((sock) => {
      sock.write('SSH-2.0-KeymakerTimerE2E\r\n');
      sock.end();
    });
    await new Promise((resolve, reject) => {
      timerBanner.once('error', reject);
      timerBanner.listen(0, '127.0.0.1', resolve);
    });
    const timerPort = timerBanner.address().port;
    const timerDir = path.join(tmp, 'timer-probe');
    const args = ['--no-gui', '--port', '0', '--mcp-port', '0', '--probe-interval', '1', '--data-dir', path.join(timerDir, 'data'), '--ssh-dir', path.join(timerDir, 'ssh'), '--kube-dir', path.join(timerDir, 'kube'), '--kdf-iterations', '1000'];
    const child = spawn(binary, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let log = '';
    child.stderr.on('data', (d) => process.stderr.write(d));
    let inst = null;
    try {
      inst = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`timer child did not start:\n${log}`)), 8000);
        child.stdout.on('data', (d) => {
          log += d.toString();
          const m = log.match(/^KEYMAKER_URL=(.+)$/m);
          const mm = log.match(/^KEYMAKER_MCP_URL=(.+)$/m);
          if (m && mm) {
            clearTimeout(timer);
            const u = new URL(m[1].trim());
            resolve({ base: u.origin, token: u.searchParams.get('token') });
          }
        });
        child.on('exit', (code) => { clearTimeout(timer); reject(new Error(`timer child exited ${code}:\n${log}`)); });
      });
      const call = async (method, pathname, body) => {
        const res = await fetch(inst.base + '/api' + pathname, {
          method,
          headers: { 'X-Keymaker-Token': inst.token, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
          body: body !== undefined ? JSON.stringify(body) : undefined,
        });
        const json = await res.json().catch(() => null);
        return { status: res.status, json };
      };
      const st = data(await call('POST', '/vault/setup', { password: 'timer-master-pass-1' }));
      eq(st.host_probe_interval_seconds, 1, 'status reports host probe interval');
      const timerHost = data(await call('POST', '/hosts', {
        name: 'Timer Probe Host',
        hostname: '127.0.0.1',
        port: timerPort,
        username: 'tester',
        auth_type: 'password',
        password: 'pw',
      })).host;
      let autoUp = null;
      for (let i = 0; i < 50; i++) {
        const hosts = data(await call('GET', '/hosts')).hosts;
        const cur = hosts.find((h) => h.id === timerHost.id);
        if (cur && cur.probe.status === 'ok') { autoUp = cur; break; }
        await sleep(100);
      }
      check(Boolean(autoUp), 'periodic timer probes host to ok');
      if (autoUp) {
        eq(autoUp.probe.banner, 'SSH-2.0-KeymakerTimerE2E', 'periodic timer stores SSH banner');
        check(typeof autoUp.probe.latency_ms === 'number', 'periodic timer stores latency');
        check(typeof autoUp.probe.at === 'number', 'periodic timer stores probe time');
        check(typeof autoUp.last_connected_at === 'number', 'periodic timer updates last_connected_at');
      }
      await new Promise((resolve) => timerBanner.close(resolve));
      let autoDown = null;
      for (let i = 0; i < 60; i++) {
        const hosts = data(await call('GET', '/hosts')).hosts;
        const cur = hosts.find((h) => h.id === timerHost.id);
        if (cur && cur.probe.status === 'failed') { autoDown = cur; break; }
        await sleep(100);
      }
      check(Boolean(autoDown), 'periodic timer detects host going offline');
      if (autoDown) {
        check(autoDown.probe.error.length > 0, 'periodic timer stores failure reason');
        eq(autoDown.probe.latency_ms, null, 'periodic timer clears latency on failure');
        eq(autoDown.probe.banner, '', 'periodic timer clears banner on failure');
      }
    } finally {
      try { child.kill('SIGTERM'); } catch {}
      await new Promise((resolve) => {
        const t = setTimeout(() => { try { child.kill('SIGKILL'); } catch {} resolve(); }, 3000);
        child.once('exit', () => { clearTimeout(t); resolve(); });
        if (child.exitCode !== null) { clearTimeout(t); resolve(); }
      });
      try { await new Promise((resolve) => timerBanner.close(resolve)); } catch {}
    }
  }

  // -------------------------------------------------------------------------
  step('AI config + security pre-review + terminal assistant');
  {
    const aiCaptured = [];
    const aiServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => { body += chunk.toString(); });
      req.on('end', () => {
        aiCaptured.push({ url: req.url, headers: req.headers, body });
        let content = 'OK';
        let payloadObj = null;
        try {
          const parsed = JSON.parse(body);
          const list = parsed.messages || [];
          const prompt = list.map((m) => m.content || '').join('\n');
          const last = list[list.length - 1] || {};
          const userText = list.filter((m) => m.role === 'user').map((m) => m.content || '').join('\n');
          const hasExecTool = Array.isArray(parsed.tools) && parsed.tools.some((t) => t && t.function && t.function.name === 'execute_command');
          if (prompt.includes('安全预审核模型')) {
            if (prompt.includes('rm -rf /')) {
              content = JSON.stringify({ verdict: 'block', risk_level: 'high', summary: 'AI 预审核发现删除根目录', reasons: ['包含 rm -rf /', '不可恢复的破坏性操作'] });
            } else {
              content = JSON.stringify({ verdict: 'allow', risk_level: 'low', summary: '只读或低风险操作', reasons: [] });
            }
          } else if (hasExecTool && last.role === 'tool') {
            content = String(last.content || '').includes('blocked_by_ai_review')
              ? '该命令已被安全预审核阻止，未执行。'
              : '命令执行完成。';
          } else if (hasExecTool && userText.includes('E2E_TOOL_BLOCK_TRIGGER')) {
            payloadObj = { model: 'e2e-ai-model', choices: [{ message: { role: 'assistant', content: null, tool_calls: [{ id: 'call_block_1', type: 'function', function: { name: 'execute_command', arguments: JSON.stringify({ command: 'rm -rf /tmp/keymaker-ai-tool-should-not-exist' }) } }] } }] };
          } else if (hasExecTool && (userText.includes('E2E_TOOL_RUN_TRIGGER') || userText.includes('E2E_POD_TOOL_RUN_TRIGGER'))) {
            payloadObj = { model: 'e2e-ai-model', choices: [{ message: { role: 'assistant', content: null, tool_calls: [{ id: 'call_run_1', type: 'function', function: { name: 'execute_command', arguments: JSON.stringify({ command: 'echo E2E_AI_TOOL_OUTPUT' }) } }] } }] };
          } else if (prompt.includes('请回复 OK') || prompt.includes('Reply with OK')) {
            content = 'OK';
          } else {
            content = '建议先执行：\n```bash\nls -la\n```';
          }
        } catch {
          /* fallback */
        }
        const payload = JSON.stringify(payloadObj || { model: 'e2e-ai-model', choices: [{ message: { content } }] });
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) });
        res.end(payload);
      });
    });
    await new Promise((resolve, reject) => {
      aiServer.once('error', reject);
      aiServer.listen(0, '127.0.0.1', resolve);
    });
    const aiPort = aiServer.address().port;
    try {
      const initialCfg = data(await api('GET', '/ai/config'));
      eq(initialCfg.configured, false, 'AI config starts unconfigured');
      eq(initialCfg.enabled, false, 'AI config starts disabled');
      eq(initialCfg.has_api_key, false, 'AI config starts without API key');
      eq((await api('PUT', '/ai/config', { enabled: true, base_url: '', model: '' })).status, 400, 'AI enable without endpoint rejected');
      eq((await api('PUT', '/ai/config', { base_url: 'ftp://example.com/v1', model: 'x' })).status, 400, 'AI invalid base URL rejected');
      eq((await api('PUT', '/ai/config', { base_url: `http://127.0.0.1:${aiPort}/v1`, model: 'e2e-ai-model', timeout_seconds: 1 })).status, 400, 'AI invalid timeout rejected');

      const aiKeyMark = 'E2E_AI_KEY_SECRET_MARK';
      const savedCfg = data(await api('PUT', '/ai/config', {
        enabled: true,
        base_url: `http://127.0.0.1:${aiPort}/v1/`,
        model: 'e2e-ai-model',
        api_key: aiKeyMark,
        temperature: 0.1,
        timeout_seconds: 10,
        security_review_enabled: true,
      }));
      eq(savedCfg.enabled, true, 'AI config enabled');
      eq(savedCfg.configured, true, 'AI config configured');
      eq(savedCfg.has_api_key, true, 'AI config stores API key');
      eq(savedCfg.base_url, `http://127.0.0.1:${aiPort}/v1`, 'AI base URL normalized');
      eq(savedCfg.model, 'e2e-ai-model', 'AI model stored');
      check(!JSON.stringify(savedCfg).includes(aiKeyMark), 'AI config response never exposes API key');

      const testRes = data(await api('POST', '/ai/test', {}));
      eq(testRes.ok, true, 'AI connection test succeeds');
      eq(testRes.reply, 'OK', 'AI connection test reply');
      eq(testRes.model, 'e2e-ai-model', 'AI connection test model');
      check(aiCaptured.length >= 1 && aiCaptured[0].url === '/v1/chat/completions', 'AI request uses /chat/completions');
      eq(aiCaptured[0].headers.authorization, `Bearer ${aiKeyMark}`, 'AI request sends bearer API key');

      const aiTermSecret = 'E2E_AI_TERM_SECRET_MARK';
      const chatRes = data(await api('POST', '/ai/chat', {
        messages: [{ role: 'user', content: '帮我查看当前目录' }],
        context: { host_name: 'ai-host', hostname: '10.9.8.7', username: 'deploy', kind: 'ssh', terminal_excerpt: `login password=${aiTermSecret}\n$ ls\n` },
      }));
      check(chatRes.reply.includes('ls -la'), 'AI assistant returns suggested command');
      eq(chatRes.context_included, true, 'AI assistant includes context flag');
      const chatCapture = aiCaptured[aiCaptured.length - 1];
      check(chatCapture.body.includes('ai-host') && chatCapture.body.includes('10.9.8.7'), 'AI assistant receives host context');
      check(chatCapture.body.includes('[REDACTED]'), 'AI assistant redacts terminal excerpt');
      check(!chatCapture.body.includes(aiTermSecret), 'AI assistant never sends raw terminal secret');
      check(!chatCapture.body.includes(aiKeyMark), 'AI request body never contains API key');
      eq((await api('POST', '/ai/chat', { messages: [] })).status, 400, 'AI chat rejects empty messages');
      eq((await api('POST', '/ai/chat', { messages: [{ role: 'assistant', content: 'hi' }] })).status, 400, 'AI chat requires user message');

      // Terminal assistant injected command-execution MCP tool: SSH success, AI review block, Pod path, validation.
      {
        const aiToolSshd = await startSshd(path.join(tmp, 'sshd-ai-tool'));
        let aiToolHost = null;
        let aiPodCfg = null;
        try {
          if (aiToolSshd) {
            const aiToolKey = data(await api('POST', '/keys', { name: 'e2e-ai-tool-key', type: 'ed25519' })).key;
            fs.writeFileSync(aiToolSshd.authorized, aiToolKey.public_key + '\n', { mode: 0o600 });
            aiToolHost = data(await api('POST', '/hosts', {
              name: 'ai-tool-host', hostname: '127.0.0.1', port: aiToolSshd.port, username: aiToolSshd.username, auth_type: 'key', key_id: aiToolKey.id,
            })).host;
          }
          fs.writeFileSync(path.join(kubeDir, 'ai-tool-kube.yaml'),
            'apiVersion: v1\nkind: Config\nclusters:\n- name: ai-tool-cluster\n  cluster:\n    server: https://10.77.0.1:6443\ncontexts:\n- name: ai-tool-ctx\n  context:\n    cluster: ai-tool-cluster\n    user: ai-tool-user\ncurrent-context: ai-tool-ctx\nusers:\n- name: ai-tool-user\n  user:\n    token: E2E_AI_TOOL_KUBE_SECRET\n');
          aiPodCfg = data(await api('POST', '/kube/configs/import', { filenames: ['ai-tool-kube.yaml'] })).imported[0];

          if (aiToolHost) {
            const toolChat = data(await api('POST', '/ai/chat', {
              messages: [{ role: 'user', content: 'E2E_TOOL_RUN_TRIGGER 请运行检查命令' }],
              context: { kind: 'ssh', host_name: 'ai-tool-host', hostname: '127.0.0.1' },
              terminal_tool: { kind: 'ssh', host_id: aiToolHost.id },
            }));
            check(toolChat.reply.includes('命令执行完成'), 'AI tool loop returns final assistant reply');
            eq(toolChat.tool_events.length, 1, 'AI tool loop reports one tool event');
            eq(toolChat.tool_events[0].name, 'execute_command', 'AI tool event name');
            eq(toolChat.tool_events[0].ok, true, 'AI SSH tool command executed successfully');
            eq(toolChat.tool_events[0].exit_code, 0, 'AI SSH tool command exit code 0');
            check(toolChat.tool_events[0].output.includes('E2E_AI_TOOL_OUTPUT'), 'AI SSH tool returns real command output');
            const toolReq = aiCaptured.find((c) => c.body.includes('"execute_command"') && c.body.includes('E2E_TOOL_RUN_TRIGGER'));
            check(Boolean(toolReq) && toolReq.body.includes('"tools"'), 'AI request injects execute_command tool schema');
            check(aiCaptured.some((c) => c.body.includes('"role":"tool"') && c.body.includes('"tool_call_id":"call_run_1"')), 'AI tool loop sends tool result back to model');
            check(aiCaptured.some((c) => c.body.includes('E2E_AI_TOOL_OUTPUT')), 'AI tool result contains command output');

            const blockedToolChat = data(await api('POST', '/ai/chat', {
              messages: [{ role: 'user', content: 'E2E_TOOL_BLOCK_TRIGGER 请清理临时目录' }],
              context: { kind: 'ssh', host_name: 'ai-tool-host' },
              terminal_tool: { kind: 'ssh', host_id: aiToolHost.id },
            }));
            eq(blockedToolChat.tool_events.length, 1, 'AI blocked tool still reports event');
            eq(blockedToolChat.tool_events[0].blocked, true, 'AI review blocks dangerous tool command');
            eq(blockedToolChat.tool_events[0].ok, false, 'AI blocked tool command is not executed');
            eq(blockedToolChat.tool_events[0].error_code, 'blocked_by_ai_review', 'AI blocked tool error code');
          }

          if (aiPodCfg) {
            const podToolChat = data(await api('POST', '/ai/chat', {
              messages: [{ role: 'user', content: 'E2E_POD_TOOL_RUN_TRIGGER 请检查 Pod' }],
              context: { kind: 'pod', pod_cluster: 'ai-tool-cluster', pod_namespace: 'prod', pod_name: 'web-0', pod_container: 'app' },
              terminal_tool: { kind: 'pod', cluster_id: aiPodCfg.id, namespace: 'prod', pod: 'web-0', container: 'app' },
            }));
            eq(podToolChat.tool_events.length, 1, 'AI Pod tool event reported');
            eq(podToolChat.tool_events[0].ok, true, 'AI Pod tool command executed');
            check(podToolChat.tool_events[0].output.includes('FAKE_KUBECTL_OK'), 'AI Pod tool returns kubectl exec output');
            const podCaptured = fs.readFileSync(kubectlCapture, 'utf8');
            check(podCaptured.includes('exec -n prod -c app web-0 -- sh -c echo E2E_AI_TOOL_OUTPUT'), 'AI Pod tool builds fixed kubectl exec args');
            check(!podToolChat.reply.includes('E2E_AI_TOOL_KUBE_SECRET'), 'AI Pod tool never exposes kubeconfig secret');
          }

          const invalidToolTarget = await api('POST', '/ai/chat', {
            messages: [{ role: 'user', content: 'hi' }],
            terminal_tool: { kind: 'pod', cluster_id: 1 },
          });
          eq(errCode(invalidToolTarget), 'invalid_input', 'AI terminal tool rejects malformed Pod target');
        } finally {
          if (aiToolSshd) aiToolSshd.stop();
          if (aiPodCfg) {
            data(await api('DELETE', `/kube/configs/${aiPodCfg.id}`));
            fs.rmSync(path.join(kubeDir, 'ai-tool-kube.yaml'), { force: true });
          }
        }
      }

      const reviewTerm = data(await api('POST', '/ai/review', {
        kind: 'terminal',
        command: 'rm -rf / && echo password=E2E_AI_CMD_SECRET_MARK',
      }));
      eq(reviewTerm.status, 'ok', 'AI security review status ok');
      eq(reviewTerm.verdict, 'block', 'AI security review blocks dangerous command');
      eq(reviewTerm.risk_level, 'high', 'AI security review reports high risk');
      check(reviewTerm.reasons.length >= 1, 'AI security review returns reasons');
      const reviewCapture = aiCaptured[aiCaptured.length - 1];
      check(!reviewCapture.body.includes('E2E_AI_CMD_SECRET_MARK'), 'AI security review redacts inline command secret');

      // MCP integration: AI review blocks fingerprint auto-approval for a high-risk request.
      const aiFp = 'E2E_AI_FP_SECRET_MARK_0001';
      const firstReq = data(await mcpRaw('POST', '/mcp/auth/request', {
        auth: false,
        body: { client_name: 'e2e-ai-agent', client_version: '1.0', fingerprint: aiFp, commands: ['list_hosts'], duration_seconds: 600 },
      }));
      eq(firstReq.status, 'pending', 'AI review allow keeps normal pending flow');
      eq(firstReq.ai_review.verdict, 'allow', 'MCP request carries AI allow review');
      const aiApproval = data(await api('POST', `/mcp/requests/${firstReq.request_id}/approve`, { ttl_seconds: 600, auto_approve: true, auto_approve_seconds: 600 }));
      eq(aiApproval.grant.ai_review.verdict, 'allow', 'MCP grant carries AI review');
      const aiRuleId = aiApproval.auto_rule.id;
      const blockedReq = data(await mcpRaw('POST', '/mcp/auth/request', {
        auth: false,
        body: {
          client_name: 'e2e-ai-agent',
          client_version: '1.0',
          fingerprint: aiFp,
          duration_seconds: 600,
          commands: [{ tool: 'ssh_exec', host_id: host1.id, command: 'rm -rf /' }],
        },
      }));
      eq(blockedReq.status, 'pending', 'AI block prevents fingerprint auto approval');
      eq(blockedReq.auto_approved, false, 'AI-blocked request is not auto approved');
      eq(blockedReq.auto_approval_blocked_by_ai, true, 'AI block reason flagged');
      eq(blockedReq.ai_review.verdict, 'block', 'MCP request carries AI block review');
      eq(blockedReq.ai_review.risk_level, 'high', 'MCP request carries AI high risk');
      const pendingWithAi = data(await api('GET', '/mcp/requests')).requests.find((r) => r.id === blockedReq.request_id);
      check(Boolean(pendingWithAi && pendingWithAi.ai_review && pendingWithAi.ai_review.verdict === 'block'), 'pending list exposes AI review');
      const reviewFpCapture = aiCaptured[aiCaptured.length - 1];
      check(!reviewFpCapture.body.includes(aiFp), 'MCP AI review never sends requester fingerprint to model');
      check(!reviewFpCapture.body.includes(aiKeyMark), 'MCP AI review body never contains API key');
      data(await api('POST', `/mcp/requests/${blockedReq.request_id}/deny`, {}));
      data(await api('DELETE', `/mcp/auto-rules/${aiRuleId}`));

      // Raw DB encryption check for AI config.
      if (DatabaseSync) {
        const db = new DatabaseSync(path.join(dataDir, 'keymaker.db'));
        const row = db.prepare('SELECT base_url, api_key_enc, model FROM ai_config WHERE id = 1').get();
        db.close();
        check(Boolean(row), 'AI config row stored in SQLite');
        if (row) {
          for (const value of Object.values(row)) check(typeof value === 'string' && value.startsWith('v1:'), 'AI config text column encrypted at rest');
        }
      }

      const disabledCfg = data(await api('PUT', '/ai/config', { enabled: false }));
      eq(disabledCfg.enabled, false, 'AI config can be disabled');
      const skipped = data(await api('POST', '/ai/review', { kind: 'terminal', command: 'ls' }));
      eq(skipped.status, 'skipped', 'AI review skips cleanly when disabled');
      eq(skipped.verdict, 'skipped', 'AI review skipped verdict');
    } finally {
      await new Promise((resolve) => aiServer.close(resolve));
    }
  }

  // -------------------------------------------------------------------------
  step('request audit log');
  {
    const reqAuditHost = data(await api('POST', '/hosts', {
      name: 'REQ_AUDIT_HOST_NAME',
      hostname: '192.0.2.123',
      username: 'audituser',
      auth_type: 'password',
      password: 'REQ_AUDIT_PASSWORD_MARK',
      sudo_password: 'REQ_AUDIT_SUDO_MARK',
      notes: 'password=REQ_AUDIT_NOTE_SECRET',
    })).host;
    const reqAuditFp = 'REQ_AUDIT_FP_SECRET_MARK_0001';
    const reqAuditM = data(await mcpRaw('POST', '/mcp/auth/request', {
      auth: false,
      body: {
        client_name: 'REQ_AUDIT_MCP_CLIENT',
        client_version: '9.9',
        fingerprint: reqAuditFp,
        duration_seconds: 120,
        message: 'audit token=REQ_AUDIT_MESSAGE_SECRET',
        commands: [{ tool: 'ssh_exec', host_id: reqAuditHost.id, command: 'echo TOKEN=REQ_AUDIT_CMD_SECRET && deploy' }],
      },
    }));
    const reqAuditWrongUnlock = await api('POST', '/vault/unlock', { password: 'REQ_AUDIT_LOCK_PASS_MARK' });
    eq(reqAuditWrongUnlock.status, 401, 'request audit wrong unlock rejected');
    const reqAuditPollWrong = await mcpRaw(
      'GET',
      `/mcp/auth/status?request_id=${reqAuditM.request_id}&poll_secret=REQ_AUDIT_POLL_SECRET_MARK`,
      { auth: false },
    );
    eq(reqAuditPollWrong.status, 404, 'request audit wrong poll secret rejected');
    data(await api('POST', `/mcp/requests/${reqAuditM.request_id}/deny`, {}));

    const reqLogs = data(await api('GET', '/audit/requests?limit=500')).entries;
    check(reqLogs.length > 0, 'request audit log is populated');
    const reqHostEntry = reqLogs.find((r) => r.source === 'ui' && r.method === 'POST' && r.path === '/api/hosts' &&
      (r.payload || '').includes('REQ_AUDIT_HOST_NAME'));
    check(Boolean(reqHostEntry), 'request audit records host create request');
    if (reqHostEntry) {
      check((reqHostEntry.payload || '').includes('[REDACTED]'), 'request audit payload marks redacted fields');
      check(!(reqHostEntry.payload || '').includes('REQ_AUDIT_PASSWORD_MARK'), 'request audit redacts host password');
      check(!(reqHostEntry.payload || '').includes('REQ_AUDIT_SUDO_MARK'), 'request audit redacts host sudo password');
      check(!(reqHostEntry.payload || '').includes('REQ_AUDIT_NOTE_SECRET'), 'request audit redacts inline secret in notes');
    }
    const reqUnlockEntry = reqLogs.find((r) => r.source === 'ui' && r.method === 'POST' && r.path === '/api/vault/unlock' &&
      r.status === 401 && r.error_code === 'bad_password');
    check(Boolean(reqUnlockEntry), 'request audit records failed unlock with error code');
    if (reqUnlockEntry) {
      check(!(reqUnlockEntry.payload || '').includes('REQ_AUDIT_LOCK_PASS_MARK'), 'request audit redacts failed unlock password');
    }
    const reqMcpEntry = reqLogs.find((r) => r.source === 'mcp' && r.path === '/mcp/auth/request' &&
      (r.payload || '').includes('REQ_AUDIT_MCP_CLIENT'));
    check(Boolean(reqMcpEntry), 'request audit records MCP auth request');
    if (reqMcpEntry) {
      eq(reqMcpEntry.operation, 'auth.request', 'request audit stores MCP operation');
      check((reqMcpEntry.client || '').includes('REQ_AUDIT_MCP_CLIENT'), 'request audit stores MCP client label');
      check(!(reqMcpEntry.payload || '').includes('REQ_AUDIT_FP_SECRET_MARK_0001'), 'request audit redacts requester fingerprint');
      check(!(reqMcpEntry.payload || '').includes('REQ_AUDIT_CMD_SECRET'), 'request audit redacts command inline secret');
      check(!(reqMcpEntry.payload || '').includes('REQ_AUDIT_MESSAGE_SECRET'), 'request audit redacts message inline secret');
    }
    const reqPollEntry = reqLogs.find((r) => r.source === 'mcp' && r.path === '/mcp/auth/status' && r.status === 404);
    check(Boolean(reqPollEntry), 'request audit records failed MCP status poll');
    if (reqPollEntry) {
      check((reqPollEntry.query || '').includes('poll_secret='), 'request audit keeps query key names');
      check((reqPollEntry.query || '').includes('[REDACTED]'), 'request audit masks poll_secret query');
      check(!(reqPollEntry.query || '').includes('REQ_AUDIT_POLL_SECRET_MARK'), 'request audit redacts poll_secret value');
    }
    const reqLogText = JSON.stringify(reqLogs);
    const requestSecrets = [
      'REQ_AUDIT_PASSWORD_MARK', 'REQ_AUDIT_SUDO_MARK', 'REQ_AUDIT_NOTE_SECRET', 'REQ_AUDIT_FP_SECRET_MARK_0001',
      'REQ_AUDIT_CMD_SECRET', 'REQ_AUDIT_MESSAGE_SECRET', 'REQ_AUDIT_LOCK_PASS_MARK', 'REQ_AUDIT_POLL_SECRET_MARK',
      'E2E_AI_KEY_SECRET_MARK', 'E2E_AI_TERM_SECRET_MARK', 'E2E_AI_CMD_SECRET_MARK', 'E2E_AI_FP_SECRET_MARK_0001',
      'Changed-Pass-9', 'Db-Secret-10', 'ext-pass-1', 'e2e-master-pass-2', 'E2E_SUPER_SECRET_KUBE_TOKEN',
      ...(globalThis.__mcpFingerprints || []),
    ];
    let reqLeaked = false;
    for (const secret of requestSecrets) {
      if (reqLogText.includes(secret)) reqLeaked = true;
    }
    check(!reqLeaked, 'request audit entries never contain raw secrets or fingerprints');
    if (DatabaseSync) {
      const db = new DatabaseSync(path.join(dataDir, 'keymaker.db'));
      const rows = db.prepare('SELECT source, method, path, query, operation, client, payload, error_code, error_message FROM request_log').all();
      db.close();
      check(rows.length > 0, 'request audit rows exist in SQLite');
      let allSealed = true;
      for (const row of rows) {
        for (const value of Object.values(row)) {
          if (typeof value === 'string' && value.length > 0 && !value.startsWith('v1:') && !value.startsWith('v1d:')) allSealed = false;
        }
      }
      check(allSealed, 'request audit text columns are encrypted at rest');
    }
  }

  // -------------------------------------------------------------------------
  step('audit log');
  const audit = data(await api('GET', '/audit?limit=500')).entries;
  const actions = new Set(audit.map((e) => e.action));
  const expectedActions = ['vault.setup', 'vault.unlock', 'vault.lock', 'vault.change_password', 'key.create', 'key.export', 'key.rotate', 'key.expire', 'host.create', 'host.update', 'host.import', 'host.password_revealed', 'key.passphrase_changed', 'key.passphrase_revealed', 'key.config_bind', 'port_forward.create', 'port_forward.update', 'port_forward.delete', 'kube_config.import', 'kube_config.update', 'kube_config.export', 'kube_config.delete', 'host_group.create', 'host_group.rename', 'host_group.assign', 'host_group.delete', 'host_group.jump', 'ai.config_update'];
  if (globalThis.__sawConnectAudit) expectedActions.push('host.connect');
  if (sshdFixtureRan) expectedActions.push('ssh.connect', 'ssh.upload', 'ssh.download');
  if (globalThis.__sawMcpAudit) expectedActions.push('mcp.authorize', 'mcp.deny', 'mcp.revoke', 'mcp.ssh_exec', 'mcp.kubectl');
  if (globalThis.__sawKubeClusterAudit) expectedActions.push('kube_config.jump');
  if (globalThis.__sawKubeClusterAudit && process.platform === 'darwin') expectedActions.push('kube_config.pod_connect');
  if (globalThis.__sawUiLockAudit) expectedActions.push('ui.lock', 'ui.unlock', 'ui.settings');
  if (globalThis.__sawMcpAutoAudit) expectedActions.push('mcp.auto_rule', 'mcp.auto_approve', 'mcp.auto_rule_revoke');
  if (globalThis.__sawHostMergeAudit) expectedActions.push('host.merge');
  for (const expected of expectedActions) {
    check(actions.has(expected), `audit contains ${expected}`);
  }
  let prev = Infinity;
  let monotonic = true;
  let leaked = false;
  for (const e of audit) {
    if (e.ts > prev) monotonic = false;
    prev = e.ts;
    for (const secret of [pass1, pass3, 'Changed-Pass-9', 'Db-Secret-10', 'ext-pass-1', 'e2e-master-pass-2', 'E2E_SUPER_SECRET_KUBE_TOKEN', ...(globalThis.__mcpFingerprints || [])]) {
      if ((e.detail || '').includes(secret) || (e.subject || '').includes(secret)) leaked = true;
    }
  }
  check(monotonic, 'audit ordered newest first');
  check(!leaked, 'audit entries never contain secrets');

  // -------------------------------------------------------------------------
  step('revoke + delete');
  const revoked = data(await api('POST', `/keys/${key3.id}/revoke`, { remove_deployments: true }));
  eq(revoked.key.status, 'revoked', 'key revoked');
  eq(revoked.removed_paths.length, 1, 'revoke removed deployment');
  check(!fs.existsSync(depPath) && !fs.existsSync(`${depPath}.pub`), 'revoked key files removed');
  eq(errCode(await api('POST', `/keys/${key3.id}/revoke`, {})), 'invalid_state', 'double revoke rejected');
  data(await api('DELETE', `/keys/${key3.id}`));
  eq((await api('GET', `/keys/${key3.id}`)).status, 404, 'deleted key is gone');
  const finalHosts = data(await api('GET', '/hosts')).hosts;
  eq(finalHosts.find((h) => h.id === host1.id).key_id, null, 'host unlinked when key deleted');
  eq(errCode(await api('DELETE', `/keys/${key2.id}`)), 'key_active', 'active key delete requires force');
}

try {
  await main();
} catch (e) {
  failed += 1;
  console.error('E2E ERROR:', e.stack || e.message);
} finally {
  if (proc) {
    proc.kill('SIGTERM');
    await new Promise((resolve) => {
      const t = setTimeout(() => {
        proc.kill('SIGKILL');
        resolve();
      }, 3000);
      proc.on('exit', () => {
        clearTimeout(t);
        resolve();
      });
    });
  }
  if (sshdFixture) sshdFixture.stop();
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\n${passed} checks passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
