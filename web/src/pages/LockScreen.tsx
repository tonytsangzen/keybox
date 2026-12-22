import { useState, type FormEvent } from 'react';
import { KeyRound, RefreshCw, ShieldCheck, Timer, Terminal, Lock, ArrowRight, Fingerprint } from 'lucide-react';
import { api, ApiError } from '../api';
import type { Status } from '../types';
import { Alert, PasswordInput, Spinner } from '../components/ui';
import { passwordStrength } from '../lib/password';

interface Props {
  status: Status;
  onAuthed: (status: Status) => void;
}

export function LockScreen({ status, onAuthed }: Props) {
  const setup = !status.initialized;
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState<'password' | 'biometric' | null>(null);
  const strength = passwordStrength(password);

  const submit = async (e?: FormEvent) => {
    e?.preventDefault();
    if (busy) return;
    setError('');
    if (setup) {
      if (password.length < 12) {
        setError('主密码至少需要 12 个字符');
        return;
      }
      if (password !== confirm) {
        setError('两次输入的主密码不一致');
        return;
      }
    } else if (!password) {
      setError('请输入主密码');
      return;
    }
    setBusy('password');
    try {
      const next = setup ? await api.setupVault(password) : await api.unlockVault(password);
      let authed = next;
      if (status.biometric_available && !next.biometric_vault_enabled) {
        try {
          authed = await api.enableVaultBiometric();
        } catch {
          authed = next;
        }
      }
      setPassword('');
      setConfirm('');
      onAuthed(authed);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : '操作失败，请重试');
    } finally {
      setBusy(null);
    }
  };

  const unlockBiometric = async () => {
    if (busy) return;
    setBusy('biometric');
    setError('');
    try {
      const next = await api.unlockVaultBiometric();
      setPassword('');
      onAuthed(next);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'biometric_cancelled') setError('已取消指纹验证');
      else setError(err instanceof ApiError ? err.message : '指纹验证失败，请重试');
    } finally {
      setBusy(null);
    }
  };

  const canBiometric = !setup && status.biometric_available && status.biometric_vault_enabled;

  return (
    <div className="lock-screen">
      <section className="lock-art">
        <div className="lock-rings" aria-hidden>
          <span />
          <span />
          <span />
        </div>
        <div className="lock-brand">
          <span className="brand-mark brand-mark-lg">
            <KeyRound size={22} strokeWidth={2.2} />
          </span>
          <div>
            <div className="brand-name">KEYMAKER</div>
            <div className="brand-sub">SSH KEY WORKBENCH</div>
          </div>
        </div>

        <div className="lock-art-body">
          <div className="lock-kicker">
            <span className="kicker-line" />
            本地优先 · 零云端依赖
          </div>
          <h1>
            你的密钥，
            <br />
            <em>只属于你。</em>
          </h1>
          <p className="lock-lead">
            把 SSH 密钥、口令与远程主机清单收进一个由主密码加密的本地保险库，并安全地送到 <code>~/.ssh</code>。
          </p>
          <ul className="lock-points">
            <li>
              <span className="lock-point-icon"><ShieldCheck size={17} /></span>
              <div>
                <strong>主密码加密保险库</strong>
                <span>AES-256-GCM 加密全部私钥与口令，PBKDF2 派生主密钥</span>
              </div>
            </li>
            <li>
              <span className="lock-point-icon"><Timer size={17} /></span>
              <div>
                <strong>临时密钥自动失效</strong>
                <span>到期自动撤销，并清理由 Keymaker 写入的部署文件</span>
              </div>
            </li>
            <li>
              <span className="lock-point-icon"><RefreshCw size={17} /></span>
              <div>
                <strong>轮换一步到位</strong>
                <span>生成新密钥、迁移主机绑定、替换旧部署文件</span>
              </div>
            </li>
            <li>
              <span className="lock-point-icon"><Terminal size={17} /></span>
              <div>
                <strong>标准 OpenSSH 格式</strong>
                <span>导出的私钥带口令加密，ssh 与 ssh-keygen 直接可用</span>
              </div>
            </li>
          </ul>
        </div>

        <div className="lock-foot">
          <span>OPENSSH KEY FORMAT</span>
          <i />
          <span>AES-256-GCM</span>
          <i />
          <span>SQLITE VAULT</span>
        </div>
      </section>

      <section className="lock-panel">
        <form className="lock-form" onSubmit={submit}>
          <div className="lock-form-eyebrow">{setup ? '首次使用' : '欢迎回来'}</div>
          <h2>{setup ? '设置主密码' : '解锁保险库'}</h2>
          <p className="lock-form-desc">
            {setup
              ? '主密码是打开保险库的唯一钥匙，用于派生加密密钥（至少 12 个字符，建议使用更长的随机密码短语）。它不会离开这台设备，也无法找回。'
              : '输入主密码以解密保存在本机的密钥、口令与主机凭据。'}
          </p>

          {canBiometric && (
            <>
              <button
                type="button"
                className="btn btn-primary btn-lg btn-block ui-lock-biometric lock-biometric"
                onClick={() => void unlockBiometric()}
                disabled={busy !== null}
              >
                {busy === 'biometric' ? <Spinner size={17} /> : <Fingerprint size={19} />}
                <span>{busy === 'biometric' ? '正在等待指纹验证…' : '使用 Touch ID 解锁保险库'}</span>
              </button>
              <div className="ui-lock-or">
                <span>或使用主密码解锁</span>
              </div>
            </>
          )}

          <div className="lock-input-group">
            <label className="field-label" htmlFor="master-password">
              主密码
            </label>
            <PasswordInput
              value={password}
              onChange={(v) => {
                setPassword(v);
                if (error) setError('');
              }}
              placeholder={setup ? '至少 12 个字符' : '输入主密码'}
              autoFocus={!canBiometric}
              autoComplete={setup ? 'new-password' : 'current-password'}
              size="lg"
              disabled={busy !== null}
              onEnter={() => {
                if (!setup) void submit();
              }}
            />
            {setup && password && (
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

          {setup && (
            <div className="lock-input-group">
              <label className="field-label" htmlFor="master-password-confirm">
                确认主密码
              </label>
              <PasswordInput
                value={confirm}
                onChange={(v) => {
                  setConfirm(v);
                  if (error) setError('');
                }}
                placeholder="再输入一次"
                autoComplete="new-password"
                size="lg"
                disabled={busy !== null}
                onEnter={() => void submit()}
              />
            </div>
          )}

          {error && <Alert kind="error">{error}</Alert>}

          <button type="submit" className="btn btn-primary btn-lg btn-block lock-submit" disabled={busy !== null || !password || (setup && !confirm)}>
            {busy === 'password' ? <Spinner size={17} /> : null}
            <span>{busy === 'password' ? (setup ? '正在创建保险库…' : '正在解锁…') : setup ? '创建保险库' : '解锁保险库'}</span>
            {busy === null && <ArrowRight size={17} />}
          </button>

          {setup ? (
            <div className="lock-note">
              请妥善保管主密码：它不会上传，也无法通过任何方式找回。遗忘后只能重置保险库。
              {status.biometric_available ? ' 创建后将自动启用 Touch ID 快速解锁。' : ''}
            </div>
          ) : (
            <div className="lock-meta">
              <Lock size={13} />
              <span>仅保存在本机</span>
              <i />
              <span>{status.counts.keys} 把密钥</span>
              <i />
              <span>{status.counts.hosts} 台主机</span>
              {status.biometric_available && !status.biometric_vault_enabled && (
                <>
                  <i />
                  <span>本次解锁后自动启用 Touch ID</span>
                </>
              )}
            </div>
          )}
        </form>
        <div className="lock-panel-foot">Keymaker v{status.version} · {status.ssh_dir}</div>
      </section>
    </div>
  );
}
