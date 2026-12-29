import { useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  FileDown,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Timer,
  Wand2,
} from 'lucide-react';
import { api, ApiError, type CreateKeyParams, type RotateParams } from '../api';
import type { KeyInfo } from '../types';
import {
  Alert,
  CopyButton,
  Field,
  Modal,
  PasswordInput,
  Segmented,
  Spinner,
  Toggle,
  useToast,
} from './ui';
import { basename, configBindSummary, formatTtl, suggestExportName } from '../lib/format';
import { generateStrongPassword, passwordStrength } from '../lib/password';

// ---------------------------------------------------------------------------
// Shared bits
// ---------------------------------------------------------------------------

const KEY_TYPES = [
  { value: 'ed25519', label: 'Ed25519', hint: '现代默认 · 更短更快' },
  { value: 'rsa-3072', label: 'RSA 3072', hint: '兼容旧版服务器' },
  { value: 'rsa-4096', label: 'RSA 4096', hint: '最高兼容性' },
  { value: 'ecdsa-p256', label: 'ECDSA P-256', hint: 'NIST 曲线 · 轻量' },
  { value: 'ecdsa-p384', label: 'ECDSA P-384', hint: 'NIST 曲线 · 更强' },
  { value: 'ecdsa-p521', label: 'ECDSA P-521', hint: 'NIST 曲线 · 最高强度' },
];

function SecretReveal({ title, secret, hint }: { title: string; secret: string; hint?: string }) {
  return (
    <div className="secret-reveal">
      <div className="secret-reveal-head">
        <span className="secret-reveal-title">{title}</span>
        <CopyButton text={secret} label="复制" toastText="已复制到剪贴板" />
      </div>
      <code className="secret-reveal-value selectable">{secret}</code>
      {hint && <div className="secret-reveal-hint">{hint}</div>}
    </div>
  );
}

function WarningList({ warnings }: { warnings: string[] }) {
  if (!warnings.length) return null;
  return (
    <Alert kind="warning">
      <div className="warning-list-title">需要注意</div>
      <ul className="warning-list">
        {warnings.map((w, i) => (
          <li key={i}>{w}</li>
        ))}
      </ul>
    </Alert>
  );
}

// ---------------------------------------------------------------------------
// Create key
// ---------------------------------------------------------------------------

interface CreateKeyModalProps {
  open: boolean;
  mode: 'standard' | 'ephemeral';
  sshDir: string;
  onClose: () => void;
  onRefresh: () => Promise<void>;
  onCreated: (key: KeyInfo, opts: { autoRevealPassphrase: boolean }) => void;
}

type PendingCreate = { key: KeyInfo; generated?: string; message: string };

export function CreateKeyModal({ open, mode, sshDir, onClose, onRefresh, onCreated }: CreateKeyModalProps) {
  const toast = useToast();
  const [name, setName] = useState('');
  const [type, setType] = useState('ed25519');
  const [passMode, setPassMode] = useState<'generate' | 'none' | 'custom'>('generate');
  const [customPass, setCustomPass] = useState('');
  const [comment, setComment] = useState('');
  const [ttlPreset, setTtlPreset] = useState('permanent');
  const [customTtl, setCustomTtl] = useState('');
  const [customTtlUnit, setCustomTtlUnit] = useState<'minutes' | 'hours' | 'days'>('hours');
  const [rotatePreset, setRotatePreset] = useState('90');
  const [customRotate, setCustomRotate] = useState('');
  const [exportNow, setExportNow] = useState(true);
  const [filename, setFilename] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [conflict, setConflict] = useState<PendingCreate | null>(null);
  const [exportIssue, setExportIssue] = useState<PendingCreate | null>(null);

  useEffect(() => {
    if (!open) return;
    setName('');
    setType('ed25519');
    setPassMode('generate');
    setCustomPass('');
    setComment('');
    setTtlPreset(mode === 'ephemeral' ? '1h' : 'permanent');
    setCustomTtl('');
    setCustomTtlUnit('hours');
    setRotatePreset('90');
    setCustomRotate('');
    setExportNow(true);
    setFilename('');
    setBusy(false);
    setError('');
    setConflict(null);
    setExportIssue(null);
  }, [open, mode]);

  const strength = passwordStrength(customPass);
  const isEphemeral = mode === 'ephemeral';
  const ttlOptions = useMemo(
    () =>
      isEphemeral
        ? [
            { value: '15m', label: '15 分钟' },
            { value: '1h', label: '1 小时' },
            { value: '8h', label: '8 小时' },
            { value: '24h', label: '24 小时' },
            { value: 'custom', label: '自定义' },
          ]
        : [
            { value: 'permanent', label: '永久' },
            { value: '7d', label: '7 天' },
            { value: '30d', label: '30 天' },
            { value: '90d', label: '90 天' },
            { value: 'custom', label: '自定义' },
          ],
    [isEphemeral],
  );

  const computeTtl = (): number | null => {
    const mult = customTtlUnit === 'minutes' ? 60 : customTtlUnit === 'hours' ? 3600 : 86400;
    switch (ttlPreset) {
      case '15m':
        return 900;
      case '1h':
        return 3600;
      case '8h':
        return 28800;
      case '24h':
        return 86400;
      case '7d':
        return 7 * 86400;
      case '30d':
        return 30 * 86400;
      case '90d':
        return 90 * 86400;
      case 'custom': {
        const v = Number(customTtl);
        if (!Number.isFinite(v) || v <= 0) throw new Error('请输入有效的有效期时长');
        const seconds = Math.round(v * mult);
        if (seconds < 1 || seconds > 315360000) throw new Error('有效期需在 1 秒到 10 年之间');
        return seconds;
      }
      default:
        return null;
    }
  };

  const computeRotate = (): number | null => {
    if (isEphemeral) return null;
    if (rotatePreset === 'none') return null;
    if (rotatePreset === 'custom') {
      const v = Number(customRotate);
      if (!Number.isInteger(v) || v < 1 || v > 3650) throw new Error('轮换周期需为 1 到 3650 天之间的整数');
      return v;
    }
    return Number(rotatePreset);
  };

  const finish = (key: KeyInfo, autoRevealPassphrase: boolean) => {
    onCreated(key, { autoRevealPassphrase });
  };

  const submit = async () => {
    if (busy) return;
    setError('');
    const trimmedName = name.trim();
    if (!trimmedName) {
      setError('请为密钥起一个便于识别的名称');
      return;
    }
    if (passMode === 'custom') {
      if (!customPass) {
        setError('请输入自定义口令，或改为自动生成');
        return;
      }
      if (customPass.length < 8) {
        setError('自定义口令至少需要 8 个字符');
        return;
      }
    }
    let ttl: number | null;
    let rotate: number | null;
    try {
      ttl = computeTtl();
      rotate = computeRotate();
    } catch (e) {
      setError(e instanceof Error ? e.message : '参数无效');
      return;
    }
    const params: CreateKeyParams = {
      name: trimmedName,
      type,
      comment: comment.trim() || undefined,
    };
    if (passMode === 'generate') params.generate_passphrase = true;
    if (passMode === 'custom') params.passphrase = customPass;
    if (ttl != null) params.expires_in_seconds = ttl;
    if (rotate != null) params.rotate_after_days = rotate;

    setBusy(true);
    let created: { key: KeyInfo; generated_passphrase?: string };
    try {
      created = await api.createKey(params);
    } catch (e) {
      setBusy(false);
      setError(e instanceof ApiError ? e.message : '创建密钥失败');
      return;
    }
    const autoReveal = Boolean(created.generated_passphrase);
    if (!exportNow) {
      setBusy(false);
      toast({ kind: 'success', title: '密钥已创建', message: `${created.key.name} · ${created.key.type_label}` });
      await onRefresh();
      finish(created.key, autoReveal);
      return;
    }
    try {
      const res = await api.exportKey(created.key.id, { filename: filename.trim() || undefined });
      setBusy(false);
      const cfg = configBindSummary(res.config);
      toast({ kind: 'success', title: '密钥已创建并导出', message: [res.deployment.path, cfg].filter(Boolean).join('；') });
      if (res.config && res.config.warnings.length > 0) {
        toast({ kind: 'warning', title: 'SSH 配置未完全更新', message: res.config.warnings.join('；') });
      }
      await onRefresh();
      finish(created.key, autoReveal);
    } catch (e) {
      setBusy(false);
      await onRefresh();
      if (e instanceof ApiError && e.code === 'file_exists') {
        setConflict({ key: created.key, generated: created.generated_passphrase, message: e.message });
      } else {
        setExportIssue({
          key: created.key,
          generated: created.generated_passphrase,
          message: e instanceof ApiError ? e.message : '导出失败',
        });
      }
    }
  };

  const resolveOverwrite = async () => {
    if (!conflict || busy) return;
    setBusy(true);
    try {
      const res = await api.exportKey(conflict.key.id, { filename: filename.trim() || undefined, overwrite: true });
      setBusy(false);
      toast({ kind: 'success', title: '已覆盖并导出', message: res.deployment.path });
      await onRefresh();
      finish(conflict.key, Boolean(conflict.generated));
    } catch (e) {
      setBusy(false);
      setExportIssue({
        key: conflict.key,
        generated: conflict.generated,
        message: e instanceof ApiError ? e.message : '覆盖导出失败',
      });
      setConflict(null);
    }
  };

  const pendingTitle = conflict ? '目标文件已存在' : '密钥已创建，但导出未完成';
  const title = conflict || exportIssue ? pendingTitle : isEphemeral ? '新建临时密钥' : '新建密钥';
  const subtitle =
    conflict || exportIssue
      ? `${(conflict ?? exportIssue)!.key.name} 已保存在保险库中，尚未写入 ~/.ssh`
      : isEphemeral
        ? '设定一个短暂的有效期，到期后自动撤销并清理部署文件。'
        : '生成一把新的 SSH 密钥，私钥与口令均使用主密码加密保存。';

  let footer;
  if (conflict) {
    footer = (
      <>
        <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => finish(conflict.key, Boolean(conflict.generated))}>
          保留密钥，稍后导出
        </button>
        <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void resolveOverwrite()}>
          {busy ? <Spinner size={15} /> : <FileDown size={15} />}
          覆盖已有文件并导出
        </button>
      </>
    );
  } else if (exportIssue) {
    footer = (
      <button type="button" className="btn btn-primary" onClick={() => finish(exportIssue.key, Boolean(exportIssue.generated))}>
        完成
      </button>
    );
  } else {
    footer = (
      <>
        <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
          取消
        </button>
        <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={busy || !name.trim()}>
          {busy ? <Spinner size={15} /> : isEphemeral ? <Timer size={15} /> : <KeyRound size={15} />}
          {busy ? '正在生成密钥…' : isEphemeral ? '创建临时密钥' : '创建密钥'}
        </button>
      </>
    );
  }

  return (
    <Modal
      open={open}
      title={title}
      subtitle={subtitle}
      icon={isEphemeral ? <Timer size={20} /> : <KeyRound size={20} />}
      onClose={onClose}
      width={660}
      dismissible={!busy}
      footer={footer}
    >
      {conflict && (
        <div className="stack-16">
          <Alert kind="warning">
            <strong>{conflict.message}</strong>
            <div className="mt-4">
              目标路径已存在其他文件。覆盖后，原文件内容将被新密钥替换（若是其他密钥的部署记录，将一并解除托管，但不会删除其他路径的文件）。
            </div>
          </Alert>
          <Alert kind="info">密钥已经保存在加密保险库中，不会因为导出冲突而丢失。</Alert>
        </div>
      )}

      {exportIssue && (
        <div className="stack-16">
          <Alert kind="error">
            <strong>{exportIssue.message}</strong>
          </Alert>
          <Alert kind="info">
            密钥已经保存在保险库中。你可以在稍后的密钥详情中重新导出到 <code>~/.ssh</code>。
          </Alert>
        </div>
      )}

      {!conflict && !exportIssue && (
        <div className="form-sections">
          <section className="form-section">
            <div className="form-section-title">基本信息</div>
            <div className="grid-2">
              <Field label="密钥名称">
                <input
                  className="input"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={isEphemeral ? '例如：ci-deploy-temp' : '例如：work-laptop'}
                  maxLength={80}
                  autoFocus
                />
              </Field>
              <Field label="注释" optional hint="写入公钥末尾，便于在服务器上辨认">
                <input
                  className="input"
                  value={comment}
                  onChange={(e) => setComment(e.target.value)}
                  placeholder="例如：user@laptop"
                  maxLength={200}
                />
              </Field>
            </div>
          </section>

          <section className="form-section">
            <div className="form-section-title">密钥算法</div>
            <div className="type-grid" role="radiogroup" aria-label="密钥算法">
              {KEY_TYPES.map((t) => (
                <button
                  key={t.value}
                  type="button"
                  role="radio"
                  aria-checked={type === t.value}
                  className={`type-option ${type === t.value ? 'type-option-active' : ''}`}
                  onClick={() => setType(t.value)}
                >
                  <span className="type-option-name">{t.label}</span>
                  <span className="type-option-hint">{t.hint}</span>
                </button>
              ))}
            </div>
          </section>

          <section className="form-section">
            <div className="form-section-title">密钥口令</div>
            <Segmented
              ariaLabel="口令方式"
              value={passMode}
              onChange={setPassMode}
              options={[
                { value: 'generate', label: '自动生成强口令' },
                { value: 'none', label: '不设口令' },
                { value: 'custom', label: '自定义口令' },
              ]}
            />
            {passMode === 'generate' && (
              <div className="inline-hint">
                <Sparkles size={14} />
                将生成 24 位高强度口令并加密保存到保险库，导出时私钥以此口令加密，可随时在详情中查看。
              </div>
            )}
            {passMode === 'none' && (
              <div className="inline-hint inline-hint-warn">
                <AlertTriangle size={14} />
                无口令私钥导出到 ~/.ssh 后会以明文保存，同用户进程（包括 AI Agent）可直接读取；仅在与系统 ssh 共用时开启导出。
              </div>
            )}
            {passMode === 'custom' && (
              <div className="stack-8">
                <PasswordInput value={customPass} onChange={setCustomPass} placeholder="输入自定义口令（至少 8 个字符）" autoComplete="new-password" />
                {customPass && (
                  <div className={`strength strength-${strength.score}`}>
                    <div className="strength-bars">
                      {[1, 2, 3, 4].map((i) => (
                        <span key={i} className={i <= strength.score ? 'on' : ''} />
                      ))}
                    </div>
                    <span className="strength-label">{strength.label}</span>
                  </div>
                )}
              </div>
            )}
          </section>

          <section className="form-section">
            <div className="form-section-title">{isEphemeral ? '有效时长' : '有效期与轮换'}</div>
            <div className="form-row">
              <span className="form-row-label">{isEphemeral ? '到期时间' : '有效期'}</span>
              <div className="chip-group">
                {ttlOptions.map((o) => (
                  <button
                    key={o.value}
                    type="button"
                    className={`chip ${ttlPreset === o.value ? 'chip-active' : ''}`}
                    onClick={() => setTtlPreset(o.value)}
                  >
                    {o.label}
                  </button>
                ))}
              </div>
            </div>
            {ttlPreset === 'custom' && (
              <div className="inline-fields">
                <input
                  className="input input-sm"
                  type="number"
                  min={1}
                  value={customTtl}
                  onChange={(e) => setCustomTtl(e.target.value)}
                  placeholder="数值"
                  style={{ width: 110 }}
                />
                <select className="select input-sm" value={customTtlUnit} onChange={(e) => setCustomTtlUnit(e.target.value as typeof customTtlUnit)}>
                  <option value="minutes">分钟后</option>
                  <option value="hours">小时后</option>
                  <option value="days">天后</option>
                </select>
              </div>
            )}
            {isEphemeral ? (
              <div className="inline-hint">
                <Timer size={14} />
                到期后密钥自动失效，同时清理由 Keybox 写入 ~/.ssh 的部署文件；被手动修改过的文件会被保留。
              </div>
            ) : (
              <>
                {ttlPreset !== 'permanent' && (
                  <div className="inline-hint inline-hint-warn">
                    <AlertTriangle size={14} />
                    设置了有效期的密钥按临时密钥管理：到期自动失效并清理部署文件，且不可再导出。
                  </div>
                )}
                <div className="form-row">
                  <span className="form-row-label">轮换周期</span>
                  <div className="chip-group">
                    {[
                      { value: 'none', label: '不提醒' },
                      { value: '30', label: '30 天' },
                      { value: '60', label: '60 天' },
                      { value: '90', label: '90 天' },
                      { value: 'custom', label: '自定义' },
                    ].map((o) => (
                      <button
                        key={o.value}
                        type="button"
                        className={`chip ${rotatePreset === o.value ? 'chip-active' : ''}`}
                        onClick={() => setRotatePreset(o.value)}
                      >
                        {o.label}
                      </button>
                    ))}
                  </div>
                </div>
                {rotatePreset === 'custom' && (
                  <div className="inline-fields">
                    <input
                      className="input input-sm"
                      type="number"
                      min={1}
                      max={3650}
                      value={customRotate}
                      onChange={(e) => setCustomRotate(e.target.value)}
                      placeholder="天数"
                      style={{ width: 120 }}
                    />
                    <span className="hint">天后提醒轮换（1–3650）</span>
                  </div>
                )}
              </>
            )}
          </section>

          <section className="form-section">
            <div className="form-section-title">导出到 ~/.ssh（可选）</div>
            <Toggle
              checked={exportNow}
              onChange={setExportNow}
              label="创建后立即导出"
              description={`写入 ${sshDir}：私钥权限 0600，同时生成同名 .pub 公钥（0644）。导出文件对同用户进程与 AI Agent 可见，不受保险库保护。`}
            />
            {exportNow && (
              <Field label="文件名" optional hint="留空将自动生成，例如 id_ed25519_work_laptop；同名文件存在时会先询问是否覆盖">
                <input
                  className="input mono"
                  value={filename}
                  onChange={(e) => setFilename(e.target.value)}
                  placeholder="自动生成"
                  maxLength={100}
                  spellCheck={false}
                />
              </Field>
            )}
            {exportNow && (
              <Alert kind="warning">
                导出到 ~/.ssh 的私钥文件对同用户进程与 AI Agent 可见；如无与系统 ssh 共用需求，保持关闭，让密钥只留在加密保险库中。
              </Alert>
            )}
          </section>

          {error && <Alert kind="error">{error}</Alert>}
        </div>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Export key
// ---------------------------------------------------------------------------

interface ExportModalProps {
  keyInfo: KeyInfo | null;
  sshDir: string;
  onClose: () => void;
  onRefresh: () => Promise<void>;
}

export function ExportKeyModal({ keyInfo, sshDir, onClose, onRefresh }: ExportModalProps) {
  const toast = useToast();
  const [filename, setFilename] = useState('');
  const [conflict, setConflict] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!keyInfo) return;
    setFilename(keyInfo.deployments.length > 0 ? basename(keyInfo.deployments[0].path) : suggestExportName(keyInfo));
    setConflict('');
    setError('');
    setBusy(false);
  }, [keyInfo]);

  const trimmed = filename.trim();
  const ownDeployment = keyInfo?.deployments.find((d) => basename(d.path) === trimmed);

  const doExport = async (overwrite: boolean) => {
    if (!keyInfo || busy) return;
    setError('');
    setBusy(true);
    try {
      const res = await api.exportKey(keyInfo.id, { filename: trimmed, overwrite });
      const cfg = configBindSummary(res.config);
      toast({ kind: 'success', title: '已导出到 ~/.ssh', message: [res.deployment.path, cfg].filter(Boolean).join('；') });
      if (res.config && res.config.warnings.length > 0) {
        toast({ kind: 'warning', title: 'SSH 配置未完全更新', message: res.config.warnings.join('；') });
      }
      await onRefresh();
      onClose();
    } catch (e) {
      if (e instanceof ApiError && e.code === 'file_exists') {
        setConflict(e.message);
      } else {
        setError(e instanceof ApiError ? e.message : '导出失败');
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={Boolean(keyInfo)}
      title="导出到 ~/.ssh"
      subtitle={keyInfo ? `${keyInfo.name} · ${keyInfo.type_label} · ${keyInfo.fingerprint}` : undefined}
      icon={<FileDown size={20} />}
      onClose={onClose}
      width={540}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
            取消
          </button>
          {conflict ? (
            <button type="button" className="btn btn-primary" onClick={() => void doExport(true)} disabled={busy}>
              {busy ? <Spinner size={15} /> : <FileDown size={15} />}
              覆盖已有文件并导出
            </button>
          ) : (
            <button type="button" className="btn btn-primary" onClick={() => void doExport(Boolean(ownDeployment))} disabled={busy || !trimmed}>
              {busy ? <Spinner size={15} /> : <FileDown size={15} />}
              {ownDeployment ? '更新部署文件' : '导出'}
            </button>
          )}
        </>
      }
    >
      {keyInfo && (
        <div className="form-sections">
          <Alert kind="warning">
            导出会在 {sshDir} 写入普通文件；~/.ssh 对同用户进程与 AI Agent 透明，导出文件不受保险库加密保护。请仅在需要与系统 ssh 共用时导出。
          </Alert>
          <Field
            label="文件名"
            hint={
              <>
                将写入 <code className="mono">{sshDir}/{trimmed || '…'}</code> 与 <code className="mono">{trimmed || '…'}.pub</code>
              </>
            }
          >
            <input
              className="input mono"
              value={filename}
              onChange={(e) => {
                setFilename(e.target.value);
                setConflict('');
                setError('');
              }}
              maxLength={100}
              spellCheck={false}
              autoFocus
            />
          </Field>

          {ownDeployment && !conflict && (
            <Alert kind="info">该文件名已是这把密钥的部署位置，导出后将直接更新现有文件（含 .pub）。</Alert>
          )}
          {conflict && (
            <Alert kind="warning">
              <strong>{conflict}</strong>
              <div className="mt-4">
                覆盖会替换该路径下的文件。如果它由其他密钥部署，其托管记录会解除，其他文件不受影响。
              </div>
            </Alert>
          )}
          {error && <Alert kind="error">{error}</Alert>}

          <div className="export-facts">
            <div>
              <span className="mono">0600</span>
              <span>私钥文件 · 权限 0600（同用户进程与 AI Agent 仍可读取）</span>
            </div>
            <div>
              <span className="mono">0644</span>
              <span>公钥 .pub · 可直接追加到服务器 authorized_keys</span>
            </div>
            <div>
              <span className="mono">OpenSSH</span>
              <span>私钥为标准 openssh-key-v1 格式，原口令保持不变</span>
            </div>
            <div>
              <span className="mono">config</span>
              <span>自动更新 ~/.ssh/config，把绑定到该密钥的主机指向导出的私钥</span>
            </div>
          </div>
        </div>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Passphrase dialog
// ---------------------------------------------------------------------------

export type PassphraseMode = 'verify' | 'set' | 'generate' | 'clear';

interface PassphraseModalProps {
  target: { key: KeyInfo; mode: PassphraseMode } | null;
  onClose: () => void;
  onChanged: () => Promise<void>;
}

export function PassphraseModal({ target, onClose, onChanged }: PassphraseModalProps) {
  const [pass, setPass] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<{ message: string; passphrase?: string; warnings: string[] } | null>(null);

  useEffect(() => {
    if (!target) return;
    setPass('');
    setError('');
    setBusy(false);
    setResult(null);
  }, [target]);

  const mode = target?.mode;
  const key = target?.key;
  const strength = passwordStrength(pass);

  const submit = async () => {
    if (!target || busy) return;
    setError('');
    if (mode === 'verify' && !pass) {
      setError('请输入密钥口令');
      return;
    }
    if (mode === 'set') {
      if (!pass) {
        setError('请输入新口令');
        return;
      }
      if (pass.length < 8) {
        setError('新口令至少需要 8 个字符');
        return;
      }
    }
    setBusy(true);
    try {
      let res;
      if (mode === 'verify') res = await api.passphraseAction(target.key.id, 'verify', { passphrase: pass });
      else if (mode === 'set') res = await api.passphraseAction(target.key.id, 'set', { passphrase: pass });
      else if (mode === 'generate') res = await api.passphraseAction(target.key.id, 'generate');
      else res = await api.passphraseAction(target.key.id, 'clear');
      await onChanged();
      const message =
        mode === 'verify'
          ? '口令验证通过，已用主密码加密保存在保险库中。'
          : mode === 'set'
            ? '口令已更换，私钥已使用新口令重新加密。'
            : mode === 'generate'
              ? '已生成新的高强度口令，私钥已重新加密。'
              : res.updated_deployments
                ? `已清除密钥口令，私钥现以无口令形式保存，并已自动同步更新 ${res.updated_deployments} 个未修改的部署私钥文件。`
                : '已清除密钥口令，私钥现以无口令形式保存。';
      setResult({ message, passphrase: res.generated_passphrase, warnings: res.warnings });
      setPass('');
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '操作失败');
    } finally {
      setBusy(false);
    }
  };

  const titleMap: Record<PassphraseMode, string> = {
    verify: '验证并保存口令',
    set: '修改密钥口令',
    generate: '自动生成新口令',
    clear: '清除密钥口令',
  };
  const iconMap: Record<PassphraseMode, ReactNode> = {
    verify: <ShieldCheck size={20} />,
    set: <KeyRound size={20} />,
    generate: <Wand2 size={20} />,
    clear: <ShieldAlert size={20} />,
  };

  let footer;
  if (result) {
    footer = (
      <button type="button" className="btn btn-primary" onClick={onClose}>
        完成
      </button>
    );
  } else if (mode === 'generate') {
    footer = (
      <>
        <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
          取消
        </button>
        <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={busy}>
          {busy ? <Spinner size={15} /> : <Wand2 size={15} />}
          生成并应用新口令
        </button>
      </>
    );
  } else if (mode === 'clear') {
    footer = (
      <>
        <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
          取消
        </button>
        <button type="button" className="btn btn-danger" onClick={() => void submit()} disabled={busy}>
          {busy ? <Spinner size={15} /> : null}
          确认清除口令
        </button>
      </>
    );
  } else {
    footer = (
      <>
        <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
          取消
        </button>
        <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={busy || !pass}>
          {busy ? <Spinner size={15} /> : null}
          {mode === 'verify' ? '验证并保存' : '更换口令'}
        </button>
      </>
    );
  }

  return (
    <Modal
      open={Boolean(target)}
      title={result ? '操作完成' : mode ? titleMap[mode] : ''}
      subtitle={key ? `${key.name} · ${key.type_label} · ${key.fingerprint}` : undefined}
      icon={mode ? iconMap[mode] : undefined}
      onClose={onClose}
      width={520}
      dismissible={!busy}
      footer={footer}
      tone={mode === 'clear' && !result ? 'danger' : 'default'}
    >
      {result ? (
        <div className="stack-16">
          <Alert kind="success">{result.message}</Alert>
          {result.passphrase && (
            <SecretReveal
              title="新口令（请妥善保存）"
              secret={result.passphrase}
              hint="口令已加密保存在保险库，可随时在密钥详情中查看；导出的私钥文件使用该口令加密。"
            />
          )}
          <WarningList warnings={result.warnings} />
        </div>
      ) : (
        <div className="form-sections">
          {mode === 'verify' && (
            <>
              <Alert kind="info">这把密钥由外部导入且设置了口令。输入正确口令后，Keybox 会验证它并用主密码加密保存，之后才能查看口令、轮换或修改口令。</Alert>
              <Field label="密钥口令">
                <PasswordInput value={pass} onChange={setPass} placeholder="输入导入前设置的私钥口令" autoFocus onEnter={() => void submit()} />
              </Field>
            </>
          )}
          {mode === 'set' && (
            <>
              <Field
                label="新口令"
                hint="至少 8 个字符；修改后导出的私钥文件将使用新口令加密，已部署的旧文件不会被自动改写。"
              >
                <div className="inline-fields">
                  <PasswordInput value={pass} onChange={setPass} placeholder="输入新口令" autoFocus autoComplete="new-password" />
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => setPass(generateStrongPassword())} title="生成 24 位强口令">
                    <Wand2 size={14} />
                    随机生成
                  </button>
                </div>
              </Field>
              {pass && (
                <div className={`strength strength-${strength.score}`}>
                  <div className="strength-bars">
                    {[1, 2, 3, 4].map((i) => (
                      <span key={i} className={i <= strength.score ? 'on' : ''} />
                    ))}
                  </div>
                  <span className="strength-label">{strength.label}</span>
                </div>
              )}
            </>
          )}
          {mode === 'generate' && (
            <>
              <Alert kind="info">
                Keybox 将生成一个 24 位随机口令（包含大小写字母、数字与符号），并用它重新加密私钥。新口令会加密保存在保险库中，完成后可直接复制。
              </Alert>
              {key && key.deployments.length > 0 && (
                <Alert kind="warning">当前有 {key.deployments.length} 个已部署文件仍使用旧口令，完成后请重新导出覆盖。</Alert>
              )}
            </>
          )}
          {mode === 'clear' && (
            <Alert kind="warning">
              <strong>清除口令后，私钥将以无口令形式存储。</strong>
              <div className="mt-4">
                之后导出的私钥文件会以明文写入 ~/.ssh（权限 0600），任何能读取该文件的同用户进程（包括 AI Agent）都可以直接使用它。已部署到 ~/.ssh 且未被修改的私钥文件会自动同步为无口令版本，使用密钥登录时不再提示输入口令；已被手动修改的部署文件不会被覆盖，需重新导出覆盖。确定要移除口令保护吗？
              </div>
            </Alert>
          )}
          {error && <Alert kind="error">{error}</Alert>}
        </div>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Rotate key
// ---------------------------------------------------------------------------

interface RotateModalProps {
  keyInfo: KeyInfo | null;
  onClose: () => void;
  onChanged: () => Promise<void>;
  onOpenKey: (id: number, autoRevealPassphrase?: boolean) => void;
  onRequestVerify: (key: KeyInfo) => void;
}

export function RotateKeyModal({ keyInfo, onClose, onChanged, onOpenKey, onRequestVerify }: RotateModalProps) {
  const [passMode, setPassMode] = useState<'preserve' | 'generate' | 'none' | 'custom'>('preserve');
  const [customPass, setCustomPass] = useState('');
  const [replaceDeployments, setReplaceDeployments] = useState(true);
  const [migrateHosts, setMigrateHosts] = useState(true);
  const [rotateChoice, setRotateChoice] = useState('inherit');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<{
    key: KeyInfo;
    generated?: string;
    warnings: string[];
    replaced: number;
    migrated: number;
  } | null>(null);

  useEffect(() => {
    if (!keyInfo) return;
    setPassMode('preserve');
    setCustomPass('');
    setReplaceDeployments(keyInfo.deployments.length > 0);
    setMigrateHosts(true);
    setRotateChoice('inherit');
    setBusy(false);
    setError('');
    setResult(null);
  }, [keyInfo]);

  const k = keyInfo;
  const strength = passwordStrength(customPass);

  const submit = async () => {
    if (!k || busy) return;
    setError('');
    if (passMode === 'custom') {
      if (!customPass) {
        setError('请输入自定义口令');
        return;
      }
      if (customPass.length < 8) {
        setError('自定义口令至少需要 8 个字符');
        return;
      }
    }
    const params: RotateParams = {
      passphrase_mode: passMode,
      replace_deployments: replaceDeployments,
      migrate_hosts: migrateHosts,
    };
    if (passMode === 'custom') params.passphrase = customPass;
    if (rotateChoice === 'none') params.rotate_after_days = null;
    else if (rotateChoice !== 'inherit') params.rotate_after_days = Number(rotateChoice);
    setBusy(true);
    try {
      const res = await api.rotateKey(k.id, params);
      await onChanged();
      setResult({
        key: res.key,
        generated: res.generated_passphrase,
        warnings: res.warnings,
        replaced: res.replaced_paths.length,
        migrated: res.migrated_hosts,
      });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '轮换失败');
    } finally {
      setBusy(false);
    }
  };

  const preserveLabel = k?.has_passphrase ? '沿用当前口令' : '保持无口令';

  let footer;
  if (result) {
    footer = (
      <>
        <button type="button" className="btn btn-secondary" onClick={onClose}>
          完成
        </button>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => {
            const key = result.key;
            const generated = result.generated;
            onClose();
            onOpenKey(key.id, Boolean(generated));
          }}
        >
          打开新密钥
          <ArrowRight size={15} />
        </button>
      </>
    );
  } else {
    footer = (
      <>
        <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
          取消
        </button>
        <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={busy || !k}>
          {busy ? <Spinner size={15} /> : <RefreshCw size={15} />}
          {busy ? '正在轮换…' : '轮换密钥'}
        </button>
      </>
    );
  }

  return (
    <Modal
      open={Boolean(k)}
      title={result ? '密钥已轮换' : '轮换密钥'}
      subtitle={k ? `${k.name} · ${k.type_label} · ${k.fingerprint}` : undefined}
      icon={result ? <ShieldCheck size={20} /> : <RefreshCw size={20} />}
      onClose={onClose}
      width={560}
      dismissible={!busy}
      footer={footer}
    >
      {result ? (
        <div className="stack-16">
          <Alert kind="success">
            已生成全新密钥对 <strong>{result.key.name}</strong>（{result.key.type_label}），旧密钥已标记为「已轮换」并停止使用。
          </Alert>
          <div className="result-grid">
            <div>
              <span className="result-label">新指纹</span>
              <span className="mono result-value">{result.key.fingerprint}</span>
            </div>
            <div>
              <span className="result-label">迁移主机</span>
              <span className="result-value">{result.migrated} 台</span>
            </div>
            <div>
              <span className="result-label">替换部署文件</span>
              <span className="result-value">{result.replaced} 个</span>
            </div>
          </div>
          {result.generated && (
            <SecretReveal
              title="新密钥口令（请妥善保存）"
              secret={result.generated}
              hint="已加密保存在保险库，打开新密钥详情即可再次查看。"
            />
          )}
          <WarningList warnings={result.warnings} />
        </div>
      ) : (
        k && (
          <div className="form-sections">
            {!k.passphrase_known && k.has_passphrase ? (
              <Alert
                kind="warning"
                action={
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => onRequestVerify(k)}>
                    去验证口令
                  </button>
                }
              >
                当前密钥的口令尚未验证保存。轮换需要解密现有私钥，请先验证口令，再回来轮换。
              </Alert>
            ) : (
              <>
                <div className="form-section">
                  <div className="form-section-title">新密钥口令</div>
                  <Segmented
                    ariaLabel="新口令策略"
                    value={passMode}
                    onChange={setPassMode}
                    options={[
                      { value: 'preserve', label: preserveLabel },
                      { value: 'generate', label: '自动生成新口令' },
                      { value: 'none', label: '不设口令' },
                      { value: 'custom', label: '自定义' },
                    ]}
                  />
                  {passMode === 'preserve' && (
                    <div className="inline-hint">
                      <ShieldCheck size={14} />
                      {k.has_passphrase ? '新密钥沿用当前口令；已验证的口令会一并保存。' : '当前密钥没有口令，新密钥也将不设口令。'}
                    </div>
                  )}
                  {passMode === 'generate' && (
                    <div className="inline-hint">
                      <Sparkles size={14} />
                      生成 24 位高强度随机口令；完成轮换后会显示一次，并保存在保险库中。
                    </div>
                  )}
                  {passMode === 'none' && (
                    <div className="inline-hint inline-hint-warn">
                      <AlertTriangle size={14} />
                      新密钥将不带口令；若导出到 ~/.ssh，私钥文件会以明文保存，对同用户进程与 AI Agent 可见。
                    </div>
                  )}
                  {passMode === 'custom' && (
                    <div className="stack-8">
                      <PasswordInput value={customPass} onChange={setCustomPass} placeholder="输入新口令（至少 8 个字符）" autoComplete="new-password" />
                      {customPass && (
                        <div className={`strength strength-${strength.score}`}>
                          <div className="strength-bars">
                            {[1, 2, 3, 4].map((i) => (
                              <span key={i} className={i <= strength.score ? 'on' : ''} />
                            ))}
                          </div>
                          <span className="strength-label">{strength.label}</span>
                        </div>
                      )}
                    </div>
                  )}
                </div>

                <div className="form-section">
                  <div className="form-section-title">同步与迁移</div>
                  <div className="toggle-stack">
                    <Toggle
                      checked={migrateHosts}
                      onChange={setMigrateHosts}
                      label="迁移远程主机绑定"
                      description="使用该密钥的主机将自动改用新密钥认证"
                    />
                    <Toggle
                      checked={replaceDeployments}
                      onChange={setReplaceDeployments}
                      disabled={k.deployments.length === 0}
                      label="替换已部署的密钥文件"
                      description={
                        k.deployments.length === 0
                          ? '当前没有已部署的文件'
                          : `将用新密钥覆盖 ${k.deployments.map((d) => basename(d.path)).join('、')}；被手动修改过的文件会被保留并提示`
                      }
                    />
                  </div>
                </div>

                <div className="form-section">
                  <div className="form-row">
                    <span className="form-row-label">新密钥轮换周期</span>
                    <select className="select input-sm" value={rotateChoice} onChange={(e) => setRotateChoice(e.target.value)} style={{ width: 180 }}>
                      <option value="inherit">
                        继承当前设置{k.rotate_after_days != null ? `（${k.rotate_after_days} 天）` : '（无）'}
                      </option>
                      <option value="none">不提醒轮换</option>
                      <option value="30">每 30 天</option>
                      <option value="60">每 60 天</option>
                      <option value="90">每 90 天</option>
                    </select>
                  </div>
                  {k.is_ephemeral && k.expires_at != null && (
                    <div className="inline-hint">
                      <Timer size={14} />
                      新密钥将继承原临时有效期时长（{formatTtl(k.expires_at - k.created_at)}）。
                    </div>
                  )}
                </div>

                {error && <Alert kind="error">{error}</Alert>}
              </>
            )}
          </div>
        )
      )}
    </Modal>
  );
}

