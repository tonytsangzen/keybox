import { useState, type FormEvent } from 'react';
import { ArrowRight, Fingerprint, KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../api';
import type { Status } from '../types';
import { Alert, PasswordInput, Spinner, cx } from '../components/ui';
import { formatTtl } from '../lib/format';
import { useEmbeddedBiometric } from '../lib/useEmbeddedBiometric';

interface Props {
  status: Status;
  onUnlocked: (status: Status) => void;
  onVaultLocked: (status: Status) => void;
}

export function UiLockScreen({ status, onUnlocked, onVaultLocked }: Props) {
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState<'password' | 'vault' | null>(null);
  const embedded = useEmbeddedBiometric({
    enabled: status.biometric_available,
    reason: '解锁 Keybox 主界面',
    onVerified: async (attestation) => {
      try {
        const next = await api.unlockUiBiometric(attestation);
        setPassword('');
        onUnlocked(next);
      } catch (err) {
        throw new Error(err instanceof ApiError ? err.message : '指纹验证失败，请重试');
      }
    },
  });

  const submitPassword = async (e?: FormEvent) => {
    e?.preventDefault();
    if (busy) return;
    if (!password) {
      setError('请输入主密码');
      return;
    }
    setBusy('password');
    setError('');
    try {
      const next = await api.unlockUi(password);
      setPassword('');
      onUnlocked(next);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : '解锁失败，请重试');
    } finally {
      setBusy(null);
    }
  };

  const lockVault = async () => {
    if (busy) return;
    embedded.cancel();
    setBusy('vault');
    setError('');
    try {
      const next = await api.lockVault();
      onVaultLocked(next);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : '锁定保险库失败');
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="ui-lock-screen">
      <div className="ui-lock-card">
        <span className="brand-mark brand-mark-lg">
          <KeyRound size={22} strokeWidth={2.2} />
        </span>
        <div className="ui-lock-eyebrow">SCREEN LOCKED</div>
        <h1>主界面已锁定</h1>
        <p className="ui-lock-desc">
          为保护屏幕内容，主界面已自动锁定。保险库仍在后台保持解锁，
          <strong>已授权的 MCP 调用继续运行</strong>，安全策略「允许」与请求者指纹自动授权规则命中的新请求仍会自动放行；需人工确认的请求只进入待处理队列，解锁后再处理。
        </p>
        <div className="ui-lock-badge">
          <ShieldCheck size={14} /> 已授权与自动审批保持运行 · 人工审批需解锁
        </div>
        {(status.mcp_pending_requests ?? 0) > 0 && (
          <Alert kind="warning" className="ui-lock-pending">
            <strong>有 {status.mcp_pending_requests} 个 MCP 授权请求等待人工确认</strong>
            <div>为避免在锁定状态下误授权，请先使用主密码或 Touch ID 解锁主界面，再核对命令列表并允许或拒绝。</div>
          </Alert>
        )}

        <form className="ui-lock-form" onSubmit={submitPassword}>
          <div className="lock-password-row">
            <div className="lock-input-group">
              <label className="field-label" htmlFor="ui-unlock-password">
                主密码
              </label>
              <PasswordInput
                value={password}
                onChange={(v) => {
                  setPassword(v);
                  if (error) setError('');
                }}
                placeholder={status.biometric_available ? '输入主密码或轻触 Touch ID' : '输入主密码解锁主界面'}
                autoFocus={!status.biometric_available || !embedded.available}
                autoComplete="current-password"
                size="lg"
                disabled={busy !== null}
                onEnter={() => void submitPassword()}
              />
            </div>
            {status.biometric_available && embedded.available && (
              <div className={cx('lock-biometric-inline', embedded.status === 'error' && 'is-error')}>
                <div
                  ref={embedded.slotRef}
                  className={cx('lock-biometric-slot', embedded.status === 'verifying' && 'is-verifying')}
                  aria-label="Touch ID 指纹识别"
                  title="Touch ID"
                />
              </div>
            )}
          </div>
          {status.biometric_available && embedded.available && (
            <div className={`lock-biometric-status lock-biometric-status-${embedded.status}`} aria-live="polite">
              {embedded.status === 'error' ? (
                <>
                  <span>{embedded.error || '指纹验证失败'}</span>
                  <button type="button" className="link-btn" onClick={embedded.retry}>重试</button>
                </>
              ) : embedded.status === 'verifying' ? (
                <span><Spinner size={12} /> 已识别，正在解锁…</span>
              ) : (
                <>
                  <span><Fingerprint size={13} /> 直接轻触 Touch ID 传感器，或输入主密码</span>
                  <button type="button" className="link-btn" onClick={embedded.retry}>重新检测</button>
                </>
              )}
            </div>
          )}
          {error && <Alert kind="error">{error}</Alert>}
          <button type="submit" className="btn btn-secondary btn-lg btn-block" disabled={busy !== null || !password}>
            {busy === 'password' ? <Spinner size={17} /> : <Lock size={16} />}
            <span>{busy === 'password' ? '正在解锁…' : '使用主密码解锁'}</span>
            {busy === null && <ArrowRight size={16} />}
          </button>
        </form>

        <div className="ui-lock-meta">
          自动锁定：{status.auto_lock_seconds > 0 ? `无操作 ${formatTtl(status.auto_lock_seconds)} 后` : '已关闭'}
          {status.biometric_available && embedded.available ? ' · Touch ID 内嵌扫描可用' : ''}
        </div>
        <button type="button" className="link-btn ui-lock-full" onClick={() => void lockVault()} disabled={busy !== null}>
          {busy === 'vault' ? '正在锁定保险库…' : '完全锁定保险库（清除密钥并撤销 MCP 授权）'}
        </button>
      </div>
    </div>
  );
}
