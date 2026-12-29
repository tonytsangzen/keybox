import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Check, KeyRound, Server, Upload, Waypoints } from 'lucide-react';
import { api, ApiError, type CreateKeyParams } from '../api';
import type { HostInfo, KeyConfigBindInfo, KeyInfo } from '../types';
import { Alert, CopyButton, Field, Modal, PasswordInput, Segmented, Spinner, Toggle } from './ui';
import { configBindSummary, shortFingerprint } from '../lib/format';

interface DeployKeyModalProps {
  open: boolean;
  presetKeyId?: number | null;
  presetHostId?: number | null;
  hosts: HostInfo[];
  keys: KeyInfo[];
  sshDir: string;
  onClose: () => void;
  onRefresh: () => Promise<void>;
}

type KeyMode = 'existing' | 'new';
type NewPassMode = 'generate' | 'none' | 'custom';

const NEW_KEY_TYPES = [
  { value: 'ed25519', label: 'Ed25519 · 现代默认，更短更快' },
  { value: 'rsa-3072', label: 'RSA 3072 · 兼容旧版服务器' },
  { value: 'rsa-4096', label: 'RSA 4096 · 最高兼容性' },
  { value: 'ecdsa-p256', label: 'ECDSA P-256 · NIST 曲线，轻量' },
  { value: 'ecdsa-p384', label: 'ECDSA P-384 · NIST 曲线，更强' },
  { value: 'ecdsa-p521', label: 'ECDSA P-521 · NIST 曲线，最高强度' },
];

interface DeployResultState {
  keyName: string;
  hostName: string;
  path: string;
  changed: boolean;
  alreadyPresent: boolean;
  bound: boolean;
  createdNewKey: boolean;
  generatedPassphrase?: string;
  exportPath?: string;
  exportPublicPath?: string;
  exportSkippedPath?: string;
  exportError?: string;
  config?: KeyConfigBindInfo;
  configError?: string;
  exportWarnings: string[];
}

interface CreatedNotice {
  keyName: string;
  generatedPassphrase?: string;
}

export function DeployKeyModal({
  open,
  presetKeyId,
  presetHostId,
  hosts,
  keys,
  sshDir,
  onClose,
  onRefresh,
}: DeployKeyModalProps) {
  const activeKeys = useMemo(() => keys.filter((k) => k.status === 'active'), [keys]);
  const activeKeysRef = useRef<KeyInfo[]>(activeKeys);
  activeKeysRef.current = activeKeys;
  const hostsRef = useRef<HostInfo[]>(hosts);
  hostsRef.current = hosts;

  const [keyMode, setKeyMode] = useState<KeyMode>('existing');
  const [keyId, setKeyId] = useState<number | null>(null);
  const [newName, setNewName] = useState('');
  const [newType, setNewType] = useState('ed25519');
  const [newPassMode, setNewPassMode] = useState<NewPassMode>('generate');
  const [newCustomPass, setNewCustomPass] = useState('');
  const [hostId, setHostId] = useState<number | null>(null);
  const [password, setPassword] = useState('');
  const [bindHost, setBindHost] = useState(true);
  const [exportToSshDir, setExportToSshDir] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<DeployResultState | null>(null);
  const [createdNotice, setCreatedNotice] = useState<CreatedNotice | null>(null);

  // Initialize only when the modal opens or its preset target changes, so background polling
  // refreshes never wipe the password the user is typing.
  useLayoutEffect(() => {
    if (!open) return;
    const currentKeys = activeKeysRef.current;
    const currentHosts = hostsRef.current;
    const presetKeyOk = presetKeyId != null && currentKeys.some((k) => k.id === presetKeyId);
    const presetHostOk = presetHostId != null && currentHosts.some((h) => h.id === presetHostId);
    const initKeyId = presetKeyOk ? presetKeyId : currentKeys[0]?.id ?? null;
    const initHost = (presetHostOk ? currentHosts.find((h) => h.id === presetHostId) : currentHosts[0]) ?? null;
    setKeyMode(initKeyId == null ? 'new' : 'existing');
    setKeyId(initKeyId);
    setNewName(initHost ? `${initHost.name.replace(/\s+/g, '-')}-key` : '');
    setNewType('ed25519');
    setNewPassMode('generate');
    setNewCustomPass('');
    setHostId(initHost?.id ?? null);
    setPassword('');
    setBindHost(true);
    setExportToSshDir(true);
    setBusy(false);
    setError('');
    setResult(null);
    setCreatedNotice(null);
  }, [open, presetKeyId, presetHostId]);

  const selectedKey = keyMode === 'existing' ? activeKeys.find((k) => k.id === keyId) ?? null : null;
  const selectedHost = hosts.find((h) => h.id === hostId) ?? null;
  const existingExportPath = selectedKey?.deployments.find((d) => d.state === 'ok')?.path ?? null;
  const effectiveExport = existingExportPath ? true : exportToSshDir;

  const hostFailed = selectedHost?.probe.status === 'failed';
  const hostBlockReason = hostFailed
    ? `最近一次探测失败${selectedHost?.probe.error ? `：${selectedHost.probe.error}` : ''}，请先在「远程主机」页重新检测连接。`
    : '';

  const customPassInvalid = newPassMode === 'custom' && newCustomPass.length > 0 && newCustomPass.length < 8;
  const canSubmit =
    !busy &&
    selectedHost != null &&
    !hostBlockReason &&
    (password.length > 0 || selectedHost.has_password) &&
    (keyMode === 'existing'
      ? keyId != null
      : newName.trim().length > 0 && (newPassMode !== 'custom' || newCustomPass.length >= 8));

  const switchKeyMode = (mode: KeyMode) => {
    if (busy) return;
    setKeyMode(mode);
    setError('');
    if (mode === 'new' && !newName.trim() && selectedHost) {
      setNewName(`${selectedHost.name.replace(/\s+/g, '-')}-key`);
    }
    if (mode === 'existing' && keyId == null && activeKeys.length > 0) {
      setKeyId(activeKeys[0].id);
    }
  };

  const changeHost = (id: number) => {
    const oldHost = hosts.find((h) => h.id === hostId) ?? null;
    const nextHost = hosts.find((h) => h.id === id) ?? null;
    if (keyMode === 'new' && nextHost) {
      const oldDefault = oldHost ? `${oldHost.name.replace(/\s+/g, '-')}-key` : '';
      if (!newName.trim() || newName === oldDefault) {
        setNewName(`${nextHost.name.replace(/\s+/g, '-')}-key`);
      }
    }
    setHostId(id);
    setPassword('');
    setError('');
  };

  const validate = (): string => {
    if (!selectedHost) return '请选择目标主机';
    if (hostBlockReason) return hostBlockReason;
    if (!password && !selectedHost.has_password) return '请输入服务器登录密码';
    if (keyMode === 'existing') {
      if (keyId == null) return '请选择要部署的密钥';
      return '';
    }
    const name = newName.trim();
    if (!name) return '请为新密钥填写名称';
    if (name.length > 80) return '密钥名称不能超过 80 个字符';
    if (newPassMode === 'custom') {
      if (!newCustomPass) return '请输入自定义密钥口令，或改为自动生成 / 无口令';
      if (newCustomPass.length < 8) return '自定义口令至少需要 8 个字符';
    }
    return '';
  };

  const submit = async () => {
    if (busy) return;
    const invalid = validate();
    if (invalid) {
      setError(invalid);
      return;
    }
    if (!selectedHost) return;
    setBusy(true);
    setError('');

    let activeKeyId: number | null = keyId;
    let activeKey: KeyInfo | null = selectedKey;
    let createdNew = false;
    let generatedPassphrase: string | undefined;
    let createdKeyInfo: { keyName: string; generatedPassphrase?: string } | null = null;

    try {
      if (keyMode === 'new') {
        const params: CreateKeyParams = { name: newName.trim(), type: newType };
        if (newPassMode === 'generate') params.generate_passphrase = true;
        if (newPassMode === 'custom') params.passphrase = newCustomPass;
        let created: { key: KeyInfo; generated_passphrase?: string };
        try {
          created = await api.createKey(params);
        } catch (e) {
          setError(e instanceof ApiError ? e.message : '创建新密钥失败');
          return;
        }
        activeKey = created.key;
        activeKeyId = created.key.id;
        createdNew = true;
        generatedPassphrase = created.generated_passphrase;
        createdKeyInfo = { keyName: created.key.name, generatedPassphrase };
      }
      if (activeKeyId == null) {
        setError('请选择要部署的密钥');
        return;
      }

      let deployed;
      try {
        deployed = await api.deployKeyToHost(selectedHost.id, {
          key_id: activeKeyId,
          ...(password ? { password } : {}),
          bind_host: bindHost,
        });
      } catch (e) {
        if (createdNew && createdKeyInfo) {
          // Keep the freshly created key selected as an existing key so the user can fix the
          // password and retry without creating a duplicate.
          setKeyId(activeKeyId);
          setKeyMode('existing');
          setCreatedNotice(createdKeyInfo);
          await onRefresh().catch(() => {});
        }
        setError(e instanceof ApiError ? e.message : '部署公钥失败');
        return;
      }

      // Export to the local SSH directory after the host deployment succeeds. Export problems are
      // reported in the result view instead of hiding the successful deployment.
      let exportPath: string | undefined;
      let exportPublicPath: string | undefined;
      let exportSkippedPath: string | undefined;
      let exportError: string | undefined;
      let exportConfig: KeyConfigBindInfo | undefined;
      let configError: string | undefined;
      let exportWarnings: string[] = [];
      const existingOkDeployment = activeKey?.deployments.find((d) => d.state === 'ok') ?? null;
      if (existingOkDeployment) {
        exportSkippedPath = existingOkDeployment.path;
        try {
          // The key files are already exported; reuse them and only sync ~/.ssh/config for bound hosts.
          const synced = await api.exportKey(activeKeyId, { config_only: true });
          exportConfig = synced.config;
          exportWarnings = synced.warnings ?? [];
        } catch (e) {
          configError = e instanceof ApiError ? e.message : '更新 ~/.ssh/config 失败';
        }
      } else if (exportToSshDir) {
        try {
          const exported = await api.exportKey(activeKeyId, {});
          exportPath = exported.deployment.path;
          exportPublicPath = exported.deployment.public_path;
          exportConfig = exported.config;
          exportWarnings = exported.warnings ?? [];
        } catch (e) {
          exportError = e instanceof ApiError ? e.message : '导出到本地 SSH 目录失败';
        }
      }

      await onRefresh();
      setResult({
        keyName: deployed.key_name || activeKey?.name || newName.trim(),
        hostName: selectedHost.name,
        path: deployed.path,
        changed: deployed.changed,
        alreadyPresent: deployed.already_present,
        bound: deployed.bound,
        createdNewKey: createdNew,
        generatedPassphrase: createdNew ? generatedPassphrase : undefined,
        exportPath,
        exportPublicPath,
        exportSkippedPath,
        exportError,
        config: exportConfig,
        configError,
        exportWarnings,
      });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '部署公钥失败');
    } finally {
      setBusy(false);
    }
  };

  const resultFooter = (
    <button type="button" className="btn btn-primary" onClick={onClose}>
      <Check size={15} /> 完成
    </button>
  );

  const formFooter = (
    <>
      <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
        取消
      </button>
      <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={!canSubmit}>
        {busy ? <Spinner size={15} /> : <Upload size={15} />}
        {busy ? '正在部署…' : keyMode === 'new' ? '新建并部署公钥' : '部署公钥'}
      </button>
    </>
  );

  return (
    <Modal
      open={open}
      title="通过密码部署公钥"
      subtitle="使用服务器登录密码连接主机，把已有密钥或新建密钥的公钥追加到远端 ~/.ssh/authorized_keys，无需手动登录服务器。"
      icon={<Upload size={19} />}
      onClose={() => {
        if (!busy) onClose();
      }}
      width={560}
      dismissible={!busy}
      footer={result ? resultFooter : formFooter}
    >
      {result ? (
        <div className="deploy-modal-body deploy-result">
          <Alert kind="success">
            <div>
              <strong>{result.alreadyPresent ? '公钥已存在于目标主机' : '公钥部署成功'}</strong>
              <div className="deploy-result-line">
                {result.hostName} · <code>{result.path}</code>
              </div>
            </div>
          </Alert>
          {result.alreadyPresent && (
            <div className="deploy-result-note">服务器 authorized_keys 中已包含该公钥，未重复写入。</div>
          )}

          <div className="deploy-result-list">
            <div className="deploy-result-row">
              <span className="deploy-result-label">密钥</span>
              <span className="deploy-result-value">
                {result.keyName}
                {result.createdNewKey ? '（本次新建）' : ''}
              </span>
            </div>
            <div className="deploy-result-row">
              <span className="deploy-result-label">主机认证</span>
              <span className="deploy-result-value">
                {result.bound ? '已绑定为密钥认证（原保存的登录密码已清除）' : '保持不变'}
              </span>
            </div>
            {result.exportPath && (
              <div className="deploy-result-row">
                <span className="deploy-result-label">本地导出</span>
                <span className="deploy-result-value">
                  <code>{result.exportPath}</code>
                  {result.exportPublicPath && (
                    <>
                      <br />
                      公钥：<code>{result.exportPublicPath}</code>
                    </>
                  )}
                </span>
              </div>
            )}
            {result.exportSkippedPath && (
              <div className="deploy-result-row">
                <span className="deploy-result-label">本地导出</span>
                <span className="deploy-result-value">
                  已存在于 <code>{result.exportSkippedPath}</code>（未修改）
                </span>
              </div>
            )}
            {!result.exportPath && !result.exportSkippedPath && !result.exportError && (
              <div className="deploy-result-row">
                <span className="deploy-result-label">本地导出</span>
                <span className="deploy-result-value">未导出到 ~/.ssh</span>
              </div>
            )}
            {result.config && (
              <div className="deploy-result-row">
                <span className="deploy-result-label">SSH 配置</span>
                <span className="deploy-result-value">
                  {configBindSummary(result.config) ||
                    (result.config.warnings.length > 0
                      ? '未修改（见下方警告）'
                      : '没有绑定到该密钥的主机，未修改 ~/.ssh/config')}
                </span>
              </div>
            )}
          </div>

          {result.exportError && (
            <Alert kind="warning">
              <span>公钥已部署到主机，但导出到本地 SSH 目录失败：{result.exportError}。可稍后在密钥详情中重试导出。</span>
            </Alert>
          )}
          {result.configError && (
            <Alert kind="warning">
              <span>公钥已部署到主机，但更新 ~/.ssh/config 失败：{result.configError}。可稍后在密钥详情中重新导出或重试绑定。</span>
            </Alert>
          )}
          {result.exportWarnings.length > 0 && (
            <Alert kind="warning">
              <ul className="warning-list">
                {result.exportWarnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </Alert>
          )}

          {result.generatedPassphrase && (
            <div className="secret-reveal">
              <div className="secret-reveal-head">
                <span className="secret-reveal-title">新密钥口令（请妥善保存）</span>
                <CopyButton text={result.generatedPassphrase} label="复制" toastText="已复制到剪贴板" />
              </div>
              <code className="secret-reveal-value selectable">{result.generatedPassphrase}</code>
              <div className="secret-reveal-hint">
                该口令用于解锁这把新密钥；之后可在密钥详情中重新查看或更换。密钥已保存在保险库中。
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="deploy-modal-body">
          <div className="deploy-key-mode">
            <Segmented<KeyMode>
              options={[
                { value: 'existing', label: '选择已有密钥' },
                { value: 'new', label: '直接新建密钥' },
              ]}
              value={keyMode}
              onChange={switchKeyMode}
              ariaLabel="密钥来源"
            />
          </div>

          {keyMode === 'existing' ? (
            activeKeys.length === 0 ? (
              <Alert kind="warning">
                保险库中没有活跃密钥。可以切换到「直接新建密钥」在部署时创建一把新密钥，或先到「密钥」页创建密钥。
              </Alert>
            ) : (
              <Field label="要部署的密钥" hint={selectedKey ? `指纹：${selectedKey.fingerprint}` : undefined}>
                <select
                  className="select"
                  value={keyId ?? ''}
                  onChange={(e) => {
                    setKeyId(Number(e.target.value));
                    setError('');
                  }}
                  disabled={busy}
                  aria-label="要部署的密钥"
                >
                  {activeKeys.map((k) => (
                    <option key={k.id} value={k.id}>
                      {k.name} · {k.type_label} · {shortFingerprint(k.fingerprint)}
                    </option>
                  ))}
                </select>
              </Field>
            )
          ) : (
            <>
              <Field label="新密钥名称" hint="用于在保险库中识别这把新密钥">
                <input
                  className="input"
                  value={newName}
                  onChange={(e) => {
                    setNewName(e.target.value);
                    setError('');
                  }}
                  placeholder="例如 deploy-web-key"
                  maxLength={80}
                  disabled={busy}
                  aria-label="新密钥名称"
                  spellCheck={false}
                />
              </Field>
              <Field label="密钥算法">
                <select
                  className="select"
                  value={newType}
                  onChange={(e) => {
                    setNewType(e.target.value);
                    setError('');
                  }}
                  disabled={busy}
                  aria-label="新密钥算法"
                >
                  {NEW_KEY_TYPES.map((t) => (
                    <option key={t.value} value={t.value}>
                      {t.label}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="密钥口令">
                <Segmented<NewPassMode>
                  options={[
                    { value: 'generate', label: '自动生成' },
                    { value: 'none', label: '无口令' },
                    { value: 'custom', label: '自定义' },
                  ]}
                  value={newPassMode}
                  onChange={(mode) => {
                    setNewPassMode(mode);
                    setError('');
                  }}
                  ariaLabel="新密钥口令方式"
                />
              </Field>
              {newPassMode === 'custom' ? (
                <Field
                  label="自定义密钥口令"
                  hint="至少 8 个字符；部署成功后仍可在密钥详情中查看或更换。"
                  error={customPassInvalid ? '自定义口令至少需要 8 个字符' : undefined}
                >
                  <PasswordInput
                    value={newCustomPass}
                    onChange={(v) => {
                      setNewCustomPass(v);
                      setError('');
                    }}
                    placeholder="输入自定义密钥口令"
                    autoComplete="new-password"
                    name="deploy-new-key-passphrase"
                    disabled={busy}
                    ariaLabel="自定义密钥口令"
                  />
                </Field>
              ) : (
                <div className="deploy-hint-line">
                  {newPassMode === 'generate'
                    ? '将自动生成 24 位随机口令，并在部署结果中显示一次（之后也可在密钥详情中查看）。'
                    : '不设置密钥口令：私钥文件将以明文保存在保险库中，导出到 ~/.ssh 时私钥文件不带口令保护。'}
                </div>
              )}
            </>
          )}

          {hosts.length === 0 ? (
            <Alert kind="warning">还没有远程主机。请先在「远程主机」页添加主机并填写服务器地址与登录用户名。</Alert>
          ) : (
            <Field label="目标主机">
              <select
                className="select"
                value={hostId ?? ''}
                onChange={(e) => changeHost(Number(e.target.value))}
                disabled={busy}
                aria-label="目标主机"
              >
                {hosts.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.name}（{h.username}@{h.hostname}:{h.port}）
                  </option>
                ))}
              </select>
            </Field>
          )}

          {selectedHost && (
            <div className="deploy-preview">
              <div className="deploy-preview-row">
                <span className="deploy-preview-label">
                  <KeyRound size={13} /> 写入位置
                </span>
                <code className="deploy-preview-value">~/.ssh/authorized_keys</code>
              </div>
              <div className="deploy-preview-row">
                <span className="deploy-preview-label">
                  <Server size={13} /> 主机当前认证
                </span>
                <span className="deploy-preview-value">
                  {selectedHost.auth_type === 'key'
                    ? `密钥认证 · ${selectedHost.key?.name ?? '未绑定密钥'}`
                    : '密码认证（已保存登录密码）'}
                </span>
              </div>
              {selectedHost.uses_jump && selectedHost.jump_chain.length > 0 && (
                <div className="deploy-preview-row">
                  <span className="deploy-preview-label">
                    <Waypoints size={13} /> 跳板链
                  </span>
                  <span className="deploy-preview-value">
                    {selectedHost.jump_chain.map((c) => c.name).join(' → ')} → {selectedHost.name}
                  </span>
                </div>
              )}
            </div>
          )}

          {hostBlockReason && <Alert kind="warning">{hostBlockReason}</Alert>}

          {selectedHost && (
            <>
              <Field
                label="服务器登录密码"
                optional={selectedHost.has_password}
                hint={
                  selectedHost.has_password
                    ? '该主机已保存登录密码：留空将使用保险库中的密码；填写则仅用于本次部署，不会修改已保存的密码。'
                    : '该主机未保存登录密码。密码仅用于本次部署并立即从内存清除，不会写入磁盘或日志。'
                }
              >
                <PasswordInput
                  value={password}
                  onChange={(v) => {
                    setPassword(v);
                    setError('');
                  }}
                  placeholder={selectedHost.has_password ? '留空使用已保存的登录密码' : '输入服务器登录密码'}
                  autoComplete="off"
                  name="deploy-host-password"
                  disabled={busy}
                  onEnter={() => void submit()}
                  ariaLabel="服务器登录密码"
                />
              </Field>

              <div className="deploy-options">
                <div className="deploy-bind-box">
                  <Toggle
                    checked={bindHost}
                    onChange={setBindHost}
                    disabled={busy}
                    label="部署成功后将该主机绑定到此密钥"
                    description={
                      selectedHost.auth_type === 'password'
                        ? '主机认证方式将切换为密钥认证，已保存的登录密码会被清除。'
                        : keyMode === 'existing' && selectedHost.key_id === keyId
                          ? '该主机已绑定这把密钥，部署后保持不变。'
                          : '主机认证方式将保持密钥认证，绑定的密钥会替换为这把密钥。'
                    }
                  />
                </div>
                <div className="deploy-bind-box">
                  <Toggle
                    checked={effectiveExport}
                    onChange={setExportToSshDir}
                    disabled={busy || Boolean(existingExportPath)}
                    label="同时导出到用户目录（~/.ssh）"
                    description={
                      existingExportPath
                        ? `该密钥已导出到 ${existingExportPath}（未修改），不会重复写出文件；仍会同步 ~/.ssh/config 中绑定到该密钥的主机。`
                        : `把私钥（0600）与 .pub 公钥导出到 ${sshDir}，并更新 ~/.ssh/config 把绑定到该密钥的主机指向导出的私钥；不会覆盖同名文件。导出文件对同用户进程与 AI Agent 可见，不受保险库保护。`
                    }
                  />
                </div>
              </div>
            </>
          )}

          {createdNotice && (
            <div className="deploy-created-notice">
              <Alert kind="warning">
                <span>
                  新密钥「<strong>{createdNotice.keyName}</strong>」已创建并保存在保险库中；修正登录密码后可再次点击部署继续，无需重复新建。
                </span>
              </Alert>
              {createdNotice.generatedPassphrase && (
                <div className="secret-reveal">
                  <div className="secret-reveal-head">
                    <span className="secret-reveal-title">新密钥口令（请妥善保存）</span>
                    <CopyButton text={createdNotice.generatedPassphrase} label="复制" toastText="已复制到剪贴板" />
                  </div>
                  <code className="secret-reveal-value selectable">{createdNotice.generatedPassphrase}</code>
                  <div className="secret-reveal-hint">该口令用于解锁这把新密钥；之后可在密钥详情中重新查看或更换。</div>
                </div>
              )}
            </div>
          )}

          {error && (
            <Alert kind="error">
              <span>{error}</span>
            </Alert>
          )}
        </div>
      )}
    </Modal>
  );
}
