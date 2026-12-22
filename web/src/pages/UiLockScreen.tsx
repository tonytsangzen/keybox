import { useState, type FormEvent } from 'react';
import { ArrowRight, Fingerprint, KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../api';
import type { Status } from '../types';
import { Alert, PasswordInput, Spinner } from '../components/ui';
import { formatTtl } from '../lib/format';

interface Props {
  status: Status;
  onUnlocked: (status: Status) => void;
  onVaultLocked: (status: Status) => void;
}

export function UiLockScreen({ status, onUnlocked, onVaultLocked }: Props) {
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState<'password' | 'biometric' | 'vault' | null>(null);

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

  const unlockBiometric = async () => {
    if (busy) return;
    setBusy('biometric');
    setError('');
    try {
      const next = await api.unlockUiBiometric();
      onUnlocked(next);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'biometric_cancelled') setError('已取消指纹验证');
      else setError(err instanceof ApiError ? err.message : '指纹验证失败，请重试');
    } finally {
      setBusy(null);
    }
  };

  const lockVault = async () => {
    if (busy) return;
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
          <strong>已经授权的 MCP 调用不受影响</strong>，会继续正常运行。
        </p>
        <div className="ui-lock-badge">
          <ShieldCheck size={14} /> 已授权的 MCP 客户端在后台继续工作
        </div>

        {status.biometric_available && (
          <>
            <button type="button" className="btn btn-primary btn-lg btn-block ui-lock-biometric" onClick={() => void unlockBiometric()} disabled={busy !== null}>
              {busy === 'biometric' ? <Spinner size={17} /> : <Fingerprint size={19} />}
              <span>{busy === 'biometric' ? '正在等待指纹验证…' : '使用 Touch ID 解锁'}</span>
            </button>
            <div className="ui-lock-or">
              <span>或使用主密码解锁</span>
            </div>
          </>
        )}

        <form className="ui-lock-form" onSubmit={submitPassword}>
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
              placeholder="输入主密码解锁主界面"
              autoFocus={!status.biometric_available}
              autoComplete="current-password"
              size="lg"
              disabled={busy !== null}
              onEnter={() => void submitPassword()}
            />
          </div>
          {error && <Alert kind="error">{error}</Alert>}
          <button type="submit" className="btn btn-secondary btn-lg btn-block" disabled={busy !== null || !password}>
            {busy === 'password' ? <Spinner size={17} /> : <Lock size={16} />}
            <span>{busy === 'password' ? '正在解锁…' : '使用主密码解锁'}</span>
            {busy === null && <ArrowRight size={16} />}
          </button>
        </form>

        <div className="ui-lock-meta">
          自动锁定：{status.auto_lock_seconds > 0 ? `无操作 ${formatTtl(status.auto_lock_seconds)} 后` : '已关闭'}
          {status.biometric_available ? ' · Touch ID 可用' : ''}
        </div>
        <button type="button" className="link-btn ui-lock-full" onClick={() => void lockVault()} disabled={busy !== null}>
          {busy === 'vault' ? '正在锁定保险库…' : '完全锁定保险库（清除密钥并撤销 MCP 授权）'}
        </button>
      </div>
    </div>
  );
}
