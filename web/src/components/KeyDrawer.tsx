import { useEffect, useState, type ReactNode } from 'react';
import {
  Ban,
  CalendarClock,
  Clock,
  Download,
  Eye,
  EyeOff,
  FileKey,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Timer,
  Trash2,
  Upload,
  Wand2,
  X,
} from 'lucide-react';
import { api, ApiError } from '../api';
import type { Deployment, KeyInfo } from '../types';
import {
  AlgoTile,
  Alert,
  ConfirmDialog,
  CopyButton,
  Drawer,
  StatusPill,
  cx,
  useToast,
} from './ui';
import type { PassphraseMode } from './KeyDialogs';
import {
  basename,
  daysBetween,
  formatCountdown,
  formatDateTime,
  formatTtl,
  shortFingerprint,
} from '../lib/format';

export interface RevealRequest {
  id: number;
  autoReveal: boolean;
  nonce: number;
}

interface Props {
  keyInfo: KeyInfo | null;
  revealRequest: RevealRequest | null;
  sshDir: string;
  now: number;
  onClose: () => void;
  onRefresh: () => Promise<void>;
  onOpenKey: (id: number) => void;
  onExport: (key: KeyInfo) => void;
  onRotate: (key: KeyInfo) => void;
  onPassphrase: (key: KeyInfo, mode: PassphraseMode) => void;
  onDeploy: (key: KeyInfo) => void;
}

type Pending =
  | { kind: 'revoke' }
  | { kind: 'delete'; force: boolean }
  | { kind: 'removeDep'; dep: Deployment; force: boolean };

function Section({ title, extra, children }: { title: string; extra?: ReactNode; children: ReactNode }) {
  return (
    <section className="drawer-section">
      <div className="drawer-section-head">
        <h3>{title}</h3>
        {extra}
      </div>
      {children}
    </section>
  );
}

export function KeyDrawer({
  keyInfo,
  revealRequest,
  sshDir,
  now,
  onClose,
  onRefresh,
  onOpenKey,
  onExport,
  onRotate,
  onPassphrase,
  onDeploy,
}: Props) {
  const toast = useToast();
  const [revealed, setRevealed] = useState<string | null>(null);
  const [revealBusy, setRevealBusy] = useState(false);
  const [revealError, setRevealError] = useState('');
  const [pending, setPending] = useState<Pending | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const keyId = keyInfo?.id;

  useEffect(() => {
    setRevealed(null);
    setRevealError('');
    setPending(null);
    setConfirmBusy(false);
    setRevealBusy(false);
  }, [keyId]);

  useEffect(() => {
    const target = keyInfo;
    if (!revealRequest || !target || revealRequest.id !== target.id || !revealRequest.autoReveal) return;
    if (!target.passphrase_known) return;
    let cancelled = false;
    setRevealBusy(true);
    setRevealError('');
    api
      .revealPassphrase(target.id)
      .then((res) => {
        if (!cancelled) setRevealed(res.passphrase);
      })
      .catch((e) => {
        if (!cancelled) setRevealError(e instanceof ApiError ? e.message : '无法读取口令');
      })
      .finally(() => {
        if (!cancelled) setRevealBusy(false);
      });
    return () => {
      cancelled = true;
    };
    // Only re-run for a new reveal request or a different key; polling refreshes must not re-reveal.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [revealRequest, keyId]);

  const reveal = async () => {
    if (!keyInfo || revealBusy) return;
    setRevealBusy(true);
    setRevealError('');
    try {
      const res = await api.revealPassphrase(keyInfo.id);
      setRevealed(res.passphrase);
    } catch (e) {
      setRevealError(e instanceof ApiError ? e.message : '无法读取口令');
    } finally {
      setRevealBusy(false);
    }
  };

  const confirmAction = async () => {
    if (!pending || !keyInfo || confirmBusy) return;
    setConfirmBusy(true);
    try {
      if (pending.kind === 'revoke') {
        const res = await api.revokeKey(keyInfo.id, true);
        await onRefresh();
        if (res.warnings.length) {
          toast({ kind: 'warning', title: '密钥已撤销，但有文件未清理', message: res.warnings[0] });
        } else {
          toast({ kind: 'success', title: '密钥已撤销', message: res.removed_paths.length ? `已清理 ${res.removed_paths.length} 个部署文件` : '该密钥不再可用' });
        }
      } else if (pending.kind === 'delete') {
        const res = await api.deleteKey(keyInfo.id, pending.force);
        await onRefresh();
        setPending(null);
        onClose();
        if (res.warnings.length) {
          toast({ kind: 'warning', title: '密钥已删除，但有文件被保留', message: res.warnings[0] });
        } else {
          toast({ kind: 'success', title: '密钥已删除' });
        }
        return;
      } else {
        const res = await api.removeDeployment(keyInfo.id, pending.dep.id, pending.force);
        await onRefresh();
        if (res.warnings.length) {
          toast({ kind: 'warning', title: res.removed ? '部署记录已移除，但部分文件被保留' : '未能移除部署文件', message: res.warnings[0] });
        } else {
          toast({ kind: 'success', title: '已移除部署文件', message: pending.dep.path });
        }
      }
      setPending(null);
    } catch (e) {
      toast({ kind: 'error', title: '操作失败', message: e instanceof ApiError ? e.message : '请稍后重试' });
    } finally {
      setConfirmBusy(false);
    }
  };

  if (!keyInfo) {
    return (
      <Drawer open={false} onClose={onClose} label="密钥详情">
        <span />
      </Drawer>
    );
  }

  const active = keyInfo.status === 'active';
  const remaining = keyInfo.expires_at != null ? keyInfo.expires_at - now : null;
  const expiryTotal = keyInfo.expires_at != null ? keyInfo.expires_at - keyInfo.created_at : null;
  const expiryPct = remaining != null && expiryTotal && expiryTotal > 0 ? Math.max(0, Math.min(100, (remaining / expiryTotal) * 100)) : 0;
  const rotateDaysLeft = keyInfo.rotate_due_at != null ? daysBetween(now, keyInfo.rotate_due_at) : null;

  return (
    <Drawer open onClose={onClose} label="密钥详情">
      <header className="drawer-head">
        <div className="drawer-head-top">
          <AlgoTile typeId={keyInfo.type_id} size="lg" />
          <div className="drawer-title-wrap">
            <h2>{keyInfo.name}</h2>
            <div className="drawer-sub">
              {keyInfo.type_label} · {keyInfo.bits} 位{keyInfo.comment ? ` · ${keyInfo.comment}` : ''}
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="关闭详情">
            <X size={18} />
          </button>
        </div>
        <div className="drawer-pills">
          <StatusPill status={keyInfo.status} />
          {keyInfo.is_ephemeral && active && remaining != null && (
            <span className="pill pill-ephemeral">
              <Timer size={12} />
              剩余 {formatCountdown(remaining)}
            </span>
          )}
          {keyInfo.rotation_due && active && <span className="pill pill-warn">到期待轮换</span>}
          {keyInfo.has_passphrase ? (
            keyInfo.passphrase_known ? (
              <span className="pill pill-muted">
                <KeyRound size={12} />
                口令已保存
              </span>
            ) : (
              <span className="pill pill-warn">口令未验证</span>
            )
          ) : (
            <span className="pill pill-muted">无口令</span>
          )}
        </div>
      </header>

      <div className="drawer-scroll">
        {revealError && <Alert kind="error">{revealError}</Alert>}

        {revealed != null && (
          <div className="revealed-box">
            <div className="revealed-head">
              <span>
                <KeyRound size={14} /> 已保存的密钥口令
              </span>
              <div className="revealed-actions">
                <CopyButton text={revealed} label="复制口令" toastText="口令已复制到剪贴板" className="copy-btn-onlight" />
                <button type="button" className="icon-btn icon-btn-ghost" onClick={() => setRevealed(null)} title="隐藏口令" aria-label="隐藏口令">
                  <EyeOff size={15} />
                </button>
              </div>
            </div>
            <code className="revealed-value selectable">{revealed}</code>
            <div className="revealed-hint">导出的私钥文件使用此口令加密；~/.ssh 中的文件对同用户进程与 AI Agent 可见，请仅在需要时导出。</div>
          </div>
        )}

        <Section title="口令保护">
          <div className="pass-card">
            <div className="pass-card-text">
              {keyInfo.passphrase_known ? (
                <>
                  <strong>口令已加密保存在保险库</strong>
                  <span>可随时查看或更换；更换或自动生成后需重新导出才能更新已部署的私钥文件，清除口令会自动同步未被修改的部署文件。</span>
                </>
              ) : keyInfo.has_passphrase ? (
                <>
                  <strong>口令尚未验证保存</strong>
                  <span>这把密钥由外部导入且设置了口令。验证通过后才能查看口令、修改口令或轮换。</span>
                </>
              ) : (
                <>
                  <strong>未设置密钥口令</strong>
                  <span>私钥文件本身不加密，导出后以明文写入权限 0600 的文件；同用户进程与 AI Agent 仍可读取。</span>
                </>
              )}
            </div>
            <div className="pass-card-actions">
              {keyInfo.passphrase_known && revealed == null && (
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => void reveal()} disabled={revealBusy}>
                  {revealBusy ? '读取中…' : (<><Eye size={14} /> 查看口令</>)}
                </button>
              )}
              {keyInfo.passphrase_known && (
                <>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => onPassphrase(keyInfo, 'set')}>
                    更换
                  </button>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => onPassphrase(keyInfo, 'generate')}>
                    <Wand2 size={14} /> 自动生成
                  </button>
                  <button type="button" className="btn btn-ghost btn-sm btn-ghost-danger" onClick={() => onPassphrase(keyInfo, 'clear')}>
                    清除口令
                  </button>
                </>
              )}
              {!keyInfo.passphrase_known && keyInfo.has_passphrase && (
                <button type="button" className="btn btn-primary btn-sm" onClick={() => onPassphrase(keyInfo, 'verify')}>
                  <ShieldCheck size={14} /> 验证并保存口令
                </button>
              )}
              {!keyInfo.has_passphrase && (
                <>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => onPassphrase(keyInfo, 'set')}>
                    设置口令
                  </button>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => onPassphrase(keyInfo, 'generate')}>
                    <Wand2 size={14} /> 自动生成
                  </button>
                </>
              )}
            </div>
          </div>
        </Section>

        <Section
          title="指纹与公钥"
          extra={
            active ? (
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => onDeploy(keyInfo)}>
                <Upload size={14} /> 通过密码部署到主机
              </button>
            ) : undefined
          }
        >
          <div className="kv-list">
            <div className="kv-row">
              <span className="kv-label">指纹</span>
              <div className="kv-value kv-mono">
                <span>{shortFingerprint(keyInfo.fingerprint)}</span>
                <CopyButton text={keyInfo.fingerprint} toastText="指纹已复制" />
              </div>
            </div>
          </div>
          <div className="code-block">
            <div className="code-block-head">
              <span>公钥 · 可追加到服务器 ~/.ssh/authorized_keys</span>
              <CopyButton text={keyInfo.public_key} label="复制公钥" toastText="公钥已复制" />
            </div>
            <code className="code-block-body selectable">{keyInfo.public_key}</code>
            <div className="code-block-foot mono">{keyInfo.fingerprint}</div>
          </div>
        </Section>

        <Section title="生命周期">
          <ol className="life-list">
            <li>
              <span className="life-dot life-dot-ink" />
              <div className="life-body">
                <div className="life-title">创建</div>
                <div className="life-desc">{formatDateTime(keyInfo.created_at)}</div>
              </div>
            </li>
            <li>
              <span className={cx('life-dot', remaining != null && remaining <= 0 ? 'life-dot-danger' : 'life-dot-brass')} />
              <div className="life-body">
                <div className="life-title">
                  有效期
                  {keyInfo.expires_at == null && <span className="life-badge">永久</span>}
                  {keyInfo.is_ephemeral && <span className="life-badge life-badge-brass">临时密钥</span>}
                  {keyInfo.expires_at != null && active && <span className="life-badge life-badge-brass">剩余 {formatCountdown(remaining ?? 0)}</span>}
                </div>
                <div className="life-desc">
                  {keyInfo.expires_at == null
                    ? '未设置到期时间，持续有效直至手动撤销或轮换。'
                    : `${formatDateTime(keyInfo.expires_at)} 到期${active ? '，到期后自动失效并清理部署文件' : ''}。`}
                </div>
                {keyInfo.expires_at != null && active && (
                  <div className="life-progress">
                    <span style={{ width: `${expiryPct}%` }} />
                  </div>
                )}
              </div>
            </li>
            <li>
              <span className={cx('life-dot', keyInfo.rotation_due ? 'life-dot-danger' : 'life-dot-steel')} />
              <div className="life-body">
                <div className="life-title">
                  轮换周期
                  {keyInfo.rotate_after_days != null ? (
                    <span className="life-badge">每 {keyInfo.rotate_after_days} 天</span>
                  ) : (
                    <span className="life-badge">未设置</span>
                  )}
                  {keyInfo.rotation_due && active && <span className="life-badge life-badge-danger">已到期，建议立即轮换</span>}
                </div>
                <div className="life-desc">
                  {keyInfo.rotate_after_days == null
                    ? '未启用轮换提醒，可随时手动轮换。'
                    : rotateDaysLeft != null
                      ? active
                        ? keyInfo.rotation_due
                          ? `原定 ${formatDateTime(keyInfo.rotate_due_at!)} 轮换，已逾期 ${Math.abs(rotateDaysLeft)} 天。`
                          : `将在 ${formatDateTime(keyInfo.rotate_due_at!)} 提醒轮换（还有 ${rotateDaysLeft} 天）。`
                        : `轮换周期为 ${keyInfo.rotate_after_days} 天。`
                      : `轮换周期为 ${keyInfo.rotate_after_days} 天。`}
                </div>
              </div>
            </li>
            {keyInfo.rotated_from != null && (
              <li>
                <span className="life-dot life-dot-moss" />
                <div className="life-body">
                  <div className="life-title">轮换来源</div>
                  <div className="life-desc">
                    由旧密钥轮换而来。
                    <button type="button" className="link-btn" onClick={() => onOpenKey(keyInfo.rotated_from!)}>
                      查看旧密钥
                    </button>
                  </div>
                </div>
              </li>
            )}
            {keyInfo.replaced_by != null && (
              <li>
                <span className="life-dot life-dot-moss" />
                <div className="life-body">
                  <div className="life-title">继任密钥</div>
                  <div className="life-desc">
                    已由新密钥替代，不再是活跃凭据。
                    <button type="button" className="link-btn" onClick={() => onOpenKey(keyInfo.replaced_by!)}>
                      查看新密钥
                    </button>
                  </div>
                </div>
              </li>
            )}
            {!active && keyInfo.revoked_at != null && (
              <li>
                <span className="life-dot life-dot-danger" />
                <div className="life-body">
                  <div className="life-title">
                    {keyInfo.status === 'expired' ? '失效' : keyInfo.status === 'revoked' ? '撤销' : '停止使用'}
                  </div>
                  <div className="life-desc">{formatDateTime(keyInfo.revoked_at)}</div>
                </div>
              </li>
            )}
          </ol>
        </Section>

        <Section
          title="部署位置 · ~/.ssh"
          extra={
            active ? (
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => onExport(keyInfo)}>
                <Download size={14} /> 导出
              </button>
            ) : undefined
          }
        >
          {keyInfo.deployments.length === 0 ? (
            <div className="deploy-empty">
              <FileKey size={18} />
              <div>
                <strong>尚未导出到 {sshDir}</strong>
                <span>{active ? '仅需系统 ssh 直接使用这把密钥时导出；导出文件对同用户进程与 AI Agent 可见。' : '这把密钥已不再活跃，无法导出。'}</span>
              </div>
            </div>
          ) : (
            <div className="deploy-list">
              {keyInfo.deployments.map((dep) => (
                <div key={dep.id} className="deploy-item">
                  <div className="deploy-item-main">
                    <div className="deploy-name-row">
                      <span className="mono deploy-name">{basename(dep.path)}</span>
                      {dep.state === 'ok' && <span className="pill pill-active">文件正常</span>}
                      {dep.state === 'modified' && <span className="pill pill-warn">已被修改</span>}
                      {dep.state === 'missing' && <span className="pill pill-muted">文件缺失</span>}
                    </div>
                    <div className="deploy-path mono">{dep.path}</div>
                    <div className="deploy-meta">
                      <Clock size={12} /> 导出于 {formatDateTime(dep.exported_at)}
                    </div>
                  </div>
                  <div className="deploy-item-actions">
                    <button
                      type="button"
                      className="icon-btn icon-btn-danger"
                      title={dep.state === 'modified' ? '强制移除部署文件' : '移除部署文件'}
                      aria-label="移除部署文件"
                      onClick={() => setPending({ kind: 'removeDep', dep, force: dep.state === 'modified' })}
                    >
                      <Trash2 size={15} />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Section>

        {keyInfo.notes && (
          <Section title="备注">
            <p className="notes-text">{keyInfo.notes}</p>
          </Section>
        )}

        <Section title="危险操作">
          <div className={cx('danger-zone', !active && 'danger-zone-single')}>
            {active && (
              <div className="danger-item">
                <div>
                  <strong>撤销密钥</strong>
                  <span>立即停止使用，并清理由 Keybox 写入且未被修改的部署文件。</span>
                </div>
                <button type="button" className="btn btn-danger-outline btn-sm" onClick={() => setPending({ kind: 'revoke' })}>
                  <Ban size={14} /> 撤销
                </button>
              </div>
            )}
            <div className="danger-item">
              <div>
                <strong>{active ? '强制删除活跃密钥' : '删除密钥'}</strong>
                <span>
                  {active
                    ? '跳过撤销直接永久删除该密钥及其部署记录，绑定它的主机会解除关联。'
                    : '永久删除该密钥记录及其部署记录，操作不可恢复。'}
                </span>
              </div>
              <button type="button" className="btn btn-danger-outline btn-sm" onClick={() => setPending({ kind: 'delete', force: active })}>
                <Trash2 size={14} /> {active ? '强制删除' : '删除'}
              </button>
            </div>
          </div>
        </Section>
      </div>

      <footer className="drawer-foot">
        <button type="button" className="btn btn-secondary" onClick={() => onRotate(keyInfo)} disabled={!active} title={active ? undefined : '只有活跃密钥可以轮换'}>
          <RefreshCw size={15} /> 轮换密钥
        </button>
        <button type="button" className="btn btn-primary" onClick={() => onExport(keyInfo)} disabled={!active} title={active ? undefined : '只有活跃密钥可以导出'}>
          <Download size={15} /> 导出到 ~/.ssh
        </button>
      </footer>

      {pending?.kind === 'revoke' && (
        <ConfirmDialog
          open
          danger
          busy={confirmBusy}
          icon={<Ban size={20} />}
          title="撤销这把密钥？"
          confirmLabel="撤销密钥"
          message={
            <div className="stack-12">
              <p>
                <strong>{keyInfo.name}</strong> 将立即变为「已撤销」，不能再用于导出或绑定主机。
              </p>
              <p>
                {keyInfo.deployments.length > 0
                  ? `将尝试清理 ${keyInfo.deployments.length} 个部署文件；被手动修改过的文件会原样保留并提示。`
                  : '当前没有需要清理的部署文件。'}
              </p>
              <p className="muted">绑定这把密钥的远程主机不会被自动修改，请记得同步更新它们的认证方式。</p>
            </div>
          }
          onClose={() => setPending(null)}
          onConfirm={() => void confirmAction()}
        />
      )}

      {pending?.kind === 'delete' && (
        <ConfirmDialog
          open
          danger
          busy={confirmBusy}
          icon={<Trash2 size={20} />}
          title={pending.force ? '强制删除活跃密钥？' : '永久删除这把密钥？'}
          confirmLabel={pending.force ? '强制删除' : '永久删除'}
          message={
            <div className="stack-12">
              <p>
                <strong>{keyInfo.name}</strong>（{shortFingerprint(keyInfo.fingerprint)}）将从保险库中永久移除，无法恢复。
              </p>
              {pending.force && (
                <p className="danger-text">
                  这把密钥目前仍处于活跃状态，且没有经过撤销流程。若其部署文件仍在使用，删除后将无法再通过 Keybox 管理它们。
                </p>
              )}
              <p className="muted">未被修改的部署文件会被一并清理；被修改过的文件将被保留。绑定它的主机会解除密钥关联。</p>
            </div>
          }
          onClose={() => setPending(null)}
          onConfirm={() => void confirmAction()}
        />
      )}

      {pending?.kind === 'removeDep' && (
        <ConfirmDialog
          open
          danger
          busy={confirmBusy}
          icon={<FileKey size={20} />}
          title={pending.dep.state === 'modified' ? '移除被修改的部署文件？' : '移除部署文件？'}
          confirmLabel={pending.dep.state === 'modified' ? '仍然移除' : '移除文件'}
          message={
            <div className="stack-12">
              <p className="mono break-all">{pending.dep.path}</p>
              {pending.dep.state === 'modified' ? (
                <p className="danger-text">
                  该文件在导出后已被修改，可能包含你的手动改动。确认后仍会删除这个私钥文件及同名 <code>.pub</code>（若存在）。
                </p>
              ) : pending.dep.state === 'missing' ? (
                <p className="muted">磁盘上的文件已不存在，将只移除 Keybox 中的部署记录。</p>
              ) : (
                <p className="muted">将删除该私钥文件及其 <code>.pub</code> 公钥文件，并移除部署记录。</p>
              )}
            </div>
          }
          onClose={() => setPending(null)}
          onConfirm={() => void confirmAction()}
        />
      )}
    </Drawer>
  );
}
