import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Boxes,
  Globe,
  KeyRound,
  KeySquare,
  LayoutDashboard,
  Lock,
  LockKeyhole,
  Network,
  Plug,
  RefreshCw,
  ScrollText,
  Server,
  Settings,
  ShieldCheck,
  SquareTerminal,
  Timer,
  type LucideIcon,
} from 'lucide-react';
import { api, ApiError, hasToken, initToken } from './api';
import type { AuditEntry, HostGroup, HostInfo, KeyInfo, Page, ProxyInfo, ScanResult, SshHostScan, Status } from './types';
import { LockScreen } from './pages/LockScreen';
import { UiLockScreen } from './pages/UiLockScreen';
import { Dashboard } from './pages/Dashboard';
import { KeysPage } from './pages/KeysPage';
import { HostsPage } from './pages/HostsPage';
import { ProxiesPage } from './pages/ProxiesPage';
import { PortForwardsPage } from './pages/PortForwardsPage';
import { KubernetesPage } from './pages/KubernetesPage';
import { McpPage } from './pages/McpPage';
import { PasswordsPage } from './pages/PasswordsPage';
import { TerminalPage } from './pages/TerminalPage';
import { AuditPage } from './pages/AuditPage';
import { SettingsPage } from './pages/SettingsPage';
import { KeyDrawer, type RevealRequest } from './components/KeyDrawer';
import { HostImportModal } from './components/HostImportModal';
import { DeployKeyModal } from './components/DeployKeyModal';
import { McpApprovalGate } from './components/McpApprovalGate';
import { HostMergeGate } from './components/HostMergeGate';
import { SshTakeoverGate } from './components/SshTakeoverGate';
import { SshHostKeyGate } from './components/SshHostKeyGate';
import { SshKeyImportModal } from './components/SshKeyImportModal';
import {
  CreateKeyModal,
  ExportKeyModal,
  PassphraseModal,
  RotateKeyModal,
  type PassphraseMode,
} from './components/KeyDialogs';
import { Alert, Field, Modal, PasswordInput, Spinner, cx, useToast } from './components/ui';
import { passwordStrength } from './lib/password';

initToken();

const NAV: { id: Page; label: string; eyebrow: string; title: string; icon: LucideIcon }[] = [
  { id: 'dashboard', label: '总览', eyebrow: 'OVERVIEW', title: '工作台', icon: LayoutDashboard },
  { id: 'keys', label: '密钥', eyebrow: 'KEY VAULT', title: '密钥', icon: KeyRound },
  { id: 'hosts', label: '远程主机', eyebrow: 'REMOTE HOSTS', title: '远程主机', icon: Server },
  { id: 'passwords', label: '密码箱', eyebrow: 'PASSWORD VAULT', title: '账号密码保管箱', icon: LockKeyhole },
  { id: 'proxies', label: '代理设置', eyebrow: 'PROXY SERVERS', title: '代理设置', icon: Globe },
  { id: 'kubernetes', label: 'Kubernetes', eyebrow: 'KUBERNETES CLUSTERS', title: 'Kubernetes 集群', icon: Boxes },
  { id: 'forwards', label: '端口映射', eyebrow: 'SSH PORT FORWARDING', title: 'SSH 端口映射', icon: Network },
  { id: 'terminal', label: 'SSH 终端', eyebrow: 'BUILT-IN SSH', title: 'SSH 终端', icon: SquareTerminal },
  { id: 'mcp', label: 'MCP 接口', eyebrow: 'AGENT ACCESS', title: 'MCP 接口', icon: Plug },
  { id: 'audit', label: '活动日志', eyebrow: 'ACTIVITY', title: '活动日志', icon: ScrollText },
  { id: 'settings', label: '设置', eyebrow: 'SETTINGS', title: '设置', icon: Settings },
];

function BootScreen({ error, onRetry }: { error: string; onRetry: () => void }) {
  return (
    <div className="boot-screen">
      <div className="boot-card">
        <span className="brand-mark brand-mark-lg">
          <KeyRound size={22} strokeWidth={2.2} />
        </span>
        <div className="boot-title">Keybox</div>
        {error ? (
          <>
            <div className="boot-error">{error}</div>
            <button type="button" className="btn btn-primary" onClick={onRetry}>
              <RefreshCw size={15} /> 重试连接
            </button>
          </>
        ) : (
          <div className="boot-loading">
            <Spinner size={18} /> 正在打开保险库…
          </div>
        )}
      </div>
    </div>
  );
}

function TokenMissing() {
  return (
    <div className="boot-screen">
      <div className="boot-card">
        <span className="brand-mark brand-mark-lg">
          <KeyRound size={22} strokeWidth={2.2} />
        </span>
        <div className="boot-title">需要访问令牌</div>
        <div className="boot-error">
          请通过 Keybox 启动的桌面窗口访问，或使用启动日志中带 <code>?token=…</code> 的完整地址打开页面。
        </div>
      </div>
    </div>
  );
}

function ChangeMasterPasswordModal({
  open,
  onClose,
  onChanged,
}: {
  open: boolean;
  onClose: () => void;
  onChanged: () => Promise<void>;
}) {
  const toast = useToast();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setCurrent('');
    setNext('');
    setConfirm('');
    setError('');
    setBusy(false);
  }, [open]);

  const strength = passwordStrength(next);

  const submit = async () => {
    if (busy) return;
    setError('');
    if (!current) return setError('请输入当前主密码');
    if (next.length < 12) return setError('新主密码至少需要 12 个字符');
    if (next !== confirm) return setError('两次输入的新主密码不一致');
    if (next === current) return setError('新主密码不能与当前主密码相同');
    setBusy(true);
    try {
      await api.changeMasterPassword(current, next);
      await onChanged();
      toast({ kind: 'success', title: '主密码已更新', message: '全部私钥与口令已使用新主密码重新加密' });
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '修改主密码失败');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      title="修改主密码"
      subtitle="更换后，保险库中的全部私钥、密钥口令与主机密码都会使用新主密码重新加密。"
      icon={<KeySquare size={20} />}
      onClose={onClose}
      width={480}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
            取消
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={busy || !current || !next || !confirm}>
            {busy ? <Spinner size={15} /> : <ShieldCheck size={15} />}
            {busy ? '正在重新加密…' : '更新主密码'}
          </button>
        </>
      }
    >
      <div className="form-sections">
        <Field label="当前主密码">
          <PasswordInput value={current} onChange={setCurrent} placeholder="输入当前使用的主密码" autoFocus autoComplete="current-password" />
        </Field>
        <Field label="新主密码" hint="至少 12 个字符；建议使用更长的随机密码短语并混合大小写字母、数字与符号。">
          <PasswordInput value={next} onChange={setNext} placeholder="输入新的主密码" autoComplete="new-password" />
        </Field>
        {next && (
          <div className={`strength strength-${strength.score}`}>
            <div className="strength-bars">
              {[1, 2, 3, 4].map((i) => (
                <span key={i} className={i <= strength.score ? 'on' : ''} />
              ))}
            </div>
            <span className="strength-label">{strength.label}</span>
          </div>
        )}
        <Field label="确认新主密码">
          <PasswordInput value={confirm} onChange={setConfirm} placeholder="再次输入新主密码" autoComplete="new-password" onEnter={() => void submit()} />
        </Field>
        <Alert kind="warning">主密码无法找回。修改后请立即牢记新主密码，锁定保险库后旧主密码将不再可用。</Alert>
        {error && <Alert kind="error">{error}</Alert>}
      </div>
    </Modal>
  );
}

function AutoLockModal({
  open,
  status,
  onClose,
  onSaved,
  onLockNow,
}: {
  open: boolean;
  status: Status;
  onClose: () => void;
  onSaved: (status: Status) => void;
  onLockNow: (status: Status) => void;
}) {
  const toast = useToast();
  const PRESETS = [
    { value: '300', label: '5 分钟' },
    { value: '900', label: '15 分钟' },
    { value: '1800', label: '30 分钟' },
    { value: '3600', label: '1 小时' },
    { value: '14400', label: '4 小时' },
  ];
  const [mode, setMode] = useState('900');
  const [customMinutes, setCustomMinutes] = useState('15');
  const [busy, setBusy] = useState<'save' | 'lock' | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!open) return;
    setError('');
    setBusy(null);
    const seconds = status.auto_lock_seconds;
    if (seconds === 0) setMode('0');
    else if (PRESETS.some((p) => Number(p.value) === seconds)) setMode(String(seconds));
    else {
      setMode('custom');
      setCustomMinutes(String(Math.round((seconds / 60) * 100) / 100));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, status.auto_lock_seconds]);

  const lockNow = async () => {
    if (busy) return;
    setBusy('lock');
    setError('');
    try {
      const st = await api.lockUi();
      onLockNow(st);
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '锁定主界面失败');
    } finally {
      setBusy(null);
    }
  };

  const save = async () => {
    if (busy) return;
    setError('');
    let seconds = 0;
    if (mode === 'custom') {
      const mins = Number(customMinutes);
      if (!Number.isFinite(mins) || mins < 1 || mins > 1440) {
        setError('自定义时间需为 1 到 1440 分钟之间的数字');
        return;
      }
      seconds = Math.round(mins * 60);
    } else {
      seconds = Number(mode);
    }
    setBusy('save');
    try {
      const st = await api.setUiSettings({ auto_lock_seconds: seconds });
      onSaved(st);
      toast({
        kind: 'success',
        title: st.auto_lock_seconds > 0 ? '自动锁定设置已保存' : '自动锁定已关闭',
        message:
          st.auto_lock_seconds > 0
            ? `无操作 ${Math.round(st.auto_lock_seconds / 60) || 1} 分钟后自动锁定主界面（已授权与自动审批的 MCP 调用保持运行；需人工确认的新授权解锁后处理）`
            : '主界面不会自动锁定',
      });
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '保存自动锁定设置失败');
    } finally {
      setBusy(null);
    }
  };

  return (
    <Modal
      open={open}
      title="自动锁定与解锁"
      subtitle="无操作达到设定时间后自动锁定主界面；已授权的 MCP 调用继续在后台运行，但新的 MCP 授权请求需解锁后才能处理。"
      icon={<Timer size={20} />}
      onClose={onClose}
      width={500}
      dismissible={busy === null}
      footer={
        <>
          <button type="button" className="btn btn-secondary auto-lock-now" onClick={() => void lockNow()} disabled={busy !== null}>
            {busy === 'lock' ? <Spinner size={15} /> : <Lock size={15} />}
            {busy === 'lock' ? '正在锁定…' : '立即锁定界面'}
          </button>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy !== null}>
            取消
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void save()} disabled={busy !== null}>
            {busy === 'save' ? <Spinner size={15} /> : <Timer size={15} />}
            {busy === 'save' ? '正在保存…' : '保存设置'}
          </button>
        </>
      }
    >
      <div className="form-sections">
        <Field label="无操作后自动锁定主界面" hint="锁定主界面会隐藏全部界面内容，但保险库保持解锁、已授权的 MCP 客户端调用与命中安全策略/自动授权规则的自动审批继续有效；锁定期间不弹人工授权窗口，需人工确认的请求保留在待处理队列，解锁后处理。">
          <select className="input" value={mode} onChange={(e) => { setMode(e.target.value); if (error) setError(''); }} disabled={busy !== null} aria-label="自动锁定时间">
            <option value="0">关闭自动锁定</option>
            {PRESETS.map((p) => (
              <option key={p.value} value={p.value}>
                {p.label}
              </option>
            ))}
            <option value="custom">自定义（分钟）</option>
          </select>
        </Field>
        {mode === 'custom' && (
          <Field label="自定义时间（分钟）" hint="1–1440 分钟">
            <input
              className="input"
              type="number"
              min={1}
              max={1440}
              step={1}
              value={customMinutes}
              onChange={(e) => { setCustomMinutes(e.target.value); if (error) setError(''); }}
              disabled={busy !== null}
              aria-label="自定义自动锁定分钟数"
            />
          </Field>
        )}
        <Alert kind="info">
          锁定主界面后，可以使用主密码解锁；在支持 Touch ID 的 macOS 设备上也可以直接使用指纹解锁。锁屏期间自动审批（安全策略「允许」与请求者指纹自动授权规则）继续生效；需要人工确认的 MCP 授权请求只显示待处理提示，不弹出授权窗口，解锁后再处理。若需要清除密钥并撤销 MCP 授权，请在锁屏上选择「完全锁定保险库」。
        </Alert>
        {error && <Alert kind="error">{error}</Alert>}
      </div>
    </Modal>
  );
}

export function App() {
  const toast = useToast();
  const [status, setStatus] = useState<Status | null>(null);
  const [bootError, setBootError] = useState('');
  const [page, setPage] = useState<Page>('dashboard');
  const [keys, setKeys] = useState<KeyInfo[]>([]);
  const [hosts, setHosts] = useState<HostInfo[]>([]);
  const [hostGroups, setHostGroups] = useState<HostGroup[]>([]);
  const [proxies, setProxies] = useState<ProxyInfo[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [hostScan, setHostScan] = useState<SshHostScan | null>(null);
  const [hostImportOpen, setHostImportOpen] = useState(false);
  const [hostImportGroupId, setHostImportGroupId] = useState<number | null>(null);
  const [scanning, setScanning] = useState(false);
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));

  const [drawer, setDrawer] = useState<RevealRequest | null>(null);
  const [createMode, setCreateMode] = useState<'standard' | 'ephemeral' | null>(null);
  const [exportTarget, setExportTarget] = useState<KeyInfo | null>(null);
  const [rotateTarget, setRotateTarget] = useState<KeyInfo | null>(null);
  const [passTarget, setPassTarget] = useState<{ key: KeyInfo; mode: PassphraseMode } | null>(null);
  const [masterOpen, setMasterOpen] = useState(false);
  const [autoLockOpen, setAutoLockOpen] = useState(false);
  const [sshKeyImportOpen, setSshKeyImportOpen] = useState(false);
  const [kubeOpenImport, setKubeOpenImport] = useState(false);
  const [deployTarget, setDeployTarget] = useState<{ keyId?: number; hostId?: number } | null>(null);
  const [forwardPresetHostId, setForwardPresetHostId] = useState<number | null>(null);
  const [mcpPending, setMcpPending] = useState(0);
  const [sshTakeoverPending, setSshTakeoverPending] = useState(0);
  const [terminalOpenRequest, setTerminalOpenRequest] = useState<{ hostId: number; address?: string; nonce: number } | null>(null);
  const [podOpenRequest, setPodOpenRequest] = useState<{ clusterId: number; namespace: string; pod: string; container: string; nonce: number } | null>(null);

  const offsetRef = useRef(0);
  const chainRef = useRef<Promise<void>>(Promise.resolve());

  const applyServerNow = useCallback((serverNow: number) => {
    offsetRef.current = serverNow - Date.now() / 1000;
    setNow(Math.floor(serverNow));
  }, []);

  const clearSensitiveView = useCallback(() => {
    setKeys([]);
    setHosts([]);
    setHostGroups([]);
    setProxies([]);
    setAudit([]);
    setScan(null);
    setHostScan(null);
    setDrawer(null);
    setCreateMode(null);
    setExportTarget(null);
    setRotateTarget(null);
    setPassTarget(null);
    setHostImportOpen(false);
    setHostImportGroupId(null);
    setDeployTarget(null);
    setMasterOpen(false);
    setAutoLockOpen(false);
    setSshKeyImportOpen(false);
    setKubeOpenImport(false);
    setForwardPresetHostId(null);
    setTerminalOpenRequest(null);
    setPodOpenRequest(null);
    setMcpPending(0);
    setSshTakeoverPending(0);
  }, []);

  const refresh = useCallback((): Promise<void> => {
    const run = async () => {
      try {
        const st = await api.status();
        setStatus(st);
        applyServerNow(st.now);
        if (st.unlocked && !st.ui_locked) {
          const [k, h, a, s, hs, px] = await Promise.all([
            api.listKeys(),
            api.listHosts(),
            api.listAudit(150),
            api.scanSsh(),
            api.scanSshHosts(),
            api.listProxies(),
          ]);
          setKeys(k.keys);
          setHosts(h.hosts);
          setHostGroups(h.groups ?? []);
          setProxies(px.proxies);
          setAudit(a.entries);
          setScan(s);
          setHostScan(hs);
          applyServerNow(k.now);
        } else {
          clearSensitiveView();
        }
        setBootError('');
      } catch (e) {
        if (e instanceof ApiError && (e.code === 'vault_locked' || e.code === 'ui_locked' || e.code === 'unauthorized')) {
          // State changed while fetching; let the next poll or user action reconcile.
          return;
        }
        setBootError(e instanceof ApiError ? e.message : '无法连接到本地服务');
      }
    };
    const next = chainRef.current.catch(() => {}).then(run);
    chainRef.current = next;
    return next;
  }, [applyServerNow, clearSensitiveView]);

  useEffect(() => {
    if (!hasToken()) return;
    void refresh();
    const id = window.setInterval(() => {
      void refresh();
    }, 3000);
    return () => window.clearInterval(id);
  }, [refresh]);


  useEffect(() => {
    const id = window.setInterval(() => {
      setNow(Math.floor(Date.now() / 1000 + offsetRef.current));
    }, 1000);
    return () => window.clearInterval(id);
  }, []);

  const visibleMcpPending = status?.ui_locked ? (status.mcp_pending_requests ?? 0) : mcpPending;
  const visibleSshTakeoverPending = status?.ui_locked ? 0 : sshTakeoverPending;

  useEffect(() => {
    if (visibleMcpPending > 0) document.title = `(${visibleMcpPending}) MCP 授权待处理 - Keybox`;
    else if (visibleSshTakeoverPending > 0) document.title = `(${visibleSshTakeoverPending}) 系统 ssh 接管待确认 - Keybox`;
    else document.title = 'Keybox';
    return () => {
      document.title = 'Keybox';
    };
  }, [visibleMcpPending, visibleSshTakeoverPending]);

  const handleLock = async () => {
    try {
      const st = await api.lockVault();
      setStatus(st);
      clearSensitiveView();
      toast({ kind: 'info', title: '保险库已锁定', message: '密钥与口令已从内存中清除' });
    } catch (e) {
      toast({ kind: 'error', title: '锁定失败', message: e instanceof ApiError ? e.message : '请稍后重试' });
    }
  };

  const handleUiLocked = useCallback(
    (st: Status) => {
      setStatus(st);
      applyServerNow(st.now);
      clearSensitiveView();
    },
    [applyServerNow, clearSensitiveView],
  );

  // Idle auto-lock: hides the main UI after the configured inactivity period. Existing MCP grants stay active.
  const lastActivityRef = useRef(Date.now());
  useEffect(() => {
    if (!status || !status.unlocked || status.ui_locked || status.auto_lock_seconds <= 0) return;
    lastActivityRef.current = Date.now();
    const bump = () => {
      lastActivityRef.current = Date.now();
    };
    const events = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart'];
    for (const ev of events) window.addEventListener(ev, bump, { passive: true });
    const limitMs = status.auto_lock_seconds * 1000;
    const timer = window.setInterval(() => {
      if (Date.now() - lastActivityRef.current >= limitMs) {
        window.clearInterval(timer);
        void api
          .lockUi()
          .then((st) => handleUiLocked(st))
          .catch(() => {});
      }
    }, 1000);
    return () => {
      window.clearInterval(timer);
      for (const ev of events) window.removeEventListener(ev, bump);
    };
  }, [status?.unlocked, status?.ui_locked, status?.auto_lock_seconds, handleUiLocked]);

  const handleAuthed = async (st: Status) => {
    setStatus(st);
    applyServerNow(st.now);
    await refresh();
  };

  const openKey = useCallback((id: number, autoRevealPassphrase = false) => {
    setDrawer((prev) => ({ id, autoReveal: autoRevealPassphrase, nonce: (prev?.nonce ?? 0) + 1 }));
  }, []);

  const rescan = async () => {
    if (scanning) return;
    setScanning(true);
    try {
      const s = await api.scanSsh();
      setScan(s);
    } catch (e) {
      toast({ kind: 'error', title: '扫描失败', message: e instanceof ApiError ? e.message : '请稍后重试' });
    } finally {
      setScanning(false);
    }
  };

  if (!hasToken()) return <TokenMissing />;
  if (!status) return <BootScreen error={bootError} onRetry={() => void refresh()} />;
  if (!status.unlocked) return <LockScreen status={status} onAuthed={(st) => void handleAuthed(st)} />;
  if (status.ui_locked) {
    return (
      <>
        <UiLockScreen
          status={status}
          onUnlocked={(st) => void handleAuthed(st)}
          onVaultLocked={(st) => {
            setStatus(st);
            clearSensitiveView();
            toast({ kind: 'info', title: '保险库已锁定', message: '密钥与口令已从内存中清除，MCP 授权已全部撤销' });
          }}
        />
      </>
    );
  }

  const nav = NAV.find((n) => n.id === page) ?? NAV[0];
  const activeKeyCount = keys.filter((k) => k.status === 'active').length;
  const drawerKey = drawer ? keys.find((k) => k.id === drawer.id) ?? null : null;

  const badgeFor = (id: Page): number => {
    if (id === 'keys') return activeKeyCount;
    if (id === 'hosts') return hosts.length;
    if (id === 'mcp') return mcpPending;
    return 0;
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark">
            <KeyRound size={20} strokeWidth={2.2} />
          </span>
          <div>
            <div className="brand-name">KEYBOX</div>
            <div className="brand-sub">SSH KEY WORKBENCH</div>
          </div>
        </div>

        <nav className="nav" aria-label="主导航">
          <div className="nav-label">工作台</div>
          {NAV.map((item) => {
            const Icon = item.icon;
            const badge = badgeFor(item.id);
            return (
              <button
                key={item.id}
                type="button"
                className={cx('nav-item', page === item.id && 'nav-item-active')}
                onClick={() => setPage(item.id)}
                aria-current={page === item.id ? 'page' : undefined}
              >
                <Icon size={18} strokeWidth={1.9} />
                <span className="nav-text">{item.label}</span>
                {badge > 0 && <span className="nav-badge">{badge}</span>}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-spacer" />

        <div className="vault-card">
          <div className="vault-card-head">
            <span className="vault-card-icon">
              <ShieldCheck size={16} />
            </span>
            <div>
              <div className="vault-card-title">保险库已解锁</div>
              <div className="vault-card-sub">AES-256-GCM · 仅本机</div>
            </div>
          </div>
          <div className="vault-card-meta">
            <span>
              <i className="dot-moss" /> {activeKeyCount} 把活跃密钥
            </span>
            <span>{hosts.length} 台主机</span>
          </div>
          <div className="vault-card-actions">
            <button type="button" className="btn-sidebar-lock" onClick={() => void handleLock()}>
              <Lock size={14} /> 锁定保险库
            </button>
            <button
              type="button"
              className="btn-sidebar-icon"
              title="自动锁定设置"
              aria-label="自动锁定设置"
              onClick={() => setAutoLockOpen(true)}
            >
              <Timer size={15} />
            </button>
            <button
              type="button"
              className="btn-sidebar-icon"
              title="修改主密码"
              aria-label="修改主密码"
              onClick={() => setMasterOpen(true)}
            >
              <KeySquare size={15} />
            </button>
          </div>
        </div>
        <div className="sidebar-foot">Keybox v{status.version}</div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div className="topbar-title">
            <div className="topbar-eyebrow">KEYBOX / {nav.eyebrow}</div>
            <h1>{nav.title}</h1>
          </div>
          <div className="topbar-right">
            {mcpPending > 0 && (
              <button
                type="button"
                className="vault-chip mcp-pending-chip"
                title="有 MCP 客户端正在等待授权，点击前往 MCP 接口页面继续允许或拒绝"
                onClick={() => setPage('mcp')}
              >
                <Plug size={13} /> MCP 授权待处理 {mcpPending}
              </button>
            )}
            {visibleSshTakeoverPending > 0 && (
              <button
                type="button"
                className="vault-chip mcp-pending-chip"
                title="系统 ssh 正在请求接管主机，请在弹窗中允许或拒绝"
                onClick={() => setPage('settings')}
              >
                <SquareTerminal size={13} /> 系统 ssh 接管待确认 {visibleSshTakeoverPending}
              </button>
            )}
            <span className="vault-chip">
              <span className="vault-chip-dot" />
              本地保险库 · 已解锁
            </span>
            <button type="button" className="icon-btn" title="刷新数据" aria-label="刷新数据" onClick={() => void refresh()}>
              <RefreshCw size={16} />
            </button>
          </div>
        </header>

        <div className="content" key={page} style={page === 'terminal' ? { display: 'none' } : undefined}>
          {page === 'dashboard' && (
            <Dashboard keys={keys} hosts={hosts} scan={scan} audit={audit} now={now} onNew={setCreateMode} onOpenKey={(id) => openKey(id)} onNavigate={setPage} onOpenSshImport={() => setSshKeyImportOpen(true)} />
          )}
          {page === 'keys' && (
            <KeysPage
              keys={keys}
              now={now}
              onNew={setCreateMode}
              onOpenKey={(id) => openKey(id)}
              onExport={setExportTarget}
              onRotate={setRotateTarget}
            />
          )}
          {page === 'hosts' && (
            <HostsPage
              hosts={hosts}
              groups={hostGroups}
              proxies={proxies}
              keys={keys}
              now={now}
              onRefresh={refresh}
              onOpenKey={(id) => openKey(id)}
              onOpenImport={(groupId) => {
                setHostImportGroupId(groupId ?? null);
                setHostImportOpen(true);
              }}
              onGoKeys={() => {
                setPage('keys');
                setCreateMode('standard');
              }}
              onDeployKey={(host) => setDeployTarget({ hostId: host.id })}
              onConnectInTerminal={(host, address) => {
                setTerminalOpenRequest((prev) => ({
                  hostId: host.id,
                  ...(address ? { address } : {}),
                  nonce: (prev?.nonce ?? 0) + 1,
                }));
                setPage('terminal');
              }}
              onPortForward={(host) => {
                setForwardPresetHostId(host.id);
                setPage('forwards');
              }}
            />
          )}
          {page === 'proxies' && <ProxiesPage proxies={proxies} onRefresh={refresh} />}
          {page === 'kubernetes' && (
            <KubernetesPage
              hosts={hosts}
              kubeDir={status.kube_dir}
              onRefresh={refresh}
              openImportRequest={kubeOpenImport}
              onConsumeOpenImport={() => setKubeOpenImport(false)}
              onConnectPod={(cluster, pod, container) => {
                setPodOpenRequest((prev) => ({
                  clusterId: cluster.id,
                  namespace: pod.namespace,
                  pod: pod.name,
                  container,
                  nonce: (prev?.nonce ?? 0) + 1,
                }));
                setPage('terminal');
              }}
            />
          )}
          {page === 'passwords' && <PasswordsPage />}
          {page === 'forwards' && (
            <PortForwardsPage
              hosts={hosts}
              presetHostId={forwardPresetHostId}
              onPresetConsumed={() => setForwardPresetHostId(null)}
              onGoHosts={() => setPage('hosts')}
              onGoKubernetes={() => setPage('kubernetes')}
            />
          )}
          {page === 'mcp' && <McpPage now={now} onRefresh={refresh} />}
          {page === 'audit' && <AuditPage entries={audit} now={now} />}
          {page === 'settings' && (
            <SettingsPage
              sshDir={status.ssh_dir}
              kubeDir={status.kube_dir}
              keyCount={keys.length}
              hostCount={hosts.length}
              hosts={hosts}
              onOpenHostImport={() => {
                setHostImportGroupId(null);
                setHostImportOpen(true);
              }}
              onOpenSshImport={() => setSshKeyImportOpen(true)}
              onOpenKubeImport={() => {
                setKubeOpenImport(true);
                setPage('kubernetes');
              }}
              onOpenAutoLock={() => setAutoLockOpen(true)}
              onOpenMasterPassword={() => setMasterOpen(true)}
              onRefresh={refresh}
            />
          )}
        </div>
        <div className="terminal-page-host" style={{ display: page === 'terminal' ? 'flex' : 'none' }}>
          <TerminalPage hosts={hosts} onGoHosts={() => setPage('hosts')} onOpenSettings={() => setPage('settings')} openRequest={terminalOpenRequest} openPodRequest={podOpenRequest} />
        </div>
      </main>

      <KeyDrawer
        keyInfo={drawerKey}
        revealRequest={drawer}
        sshDir={status.ssh_dir}
        now={now}
        onClose={() => setDrawer(null)}
        onRefresh={refresh}
        onOpenKey={(id) => openKey(id)}
        onExport={(key) => setExportTarget(key)}
        onRotate={(key) => setRotateTarget(key)}
        onPassphrase={(key, mode) => setPassTarget({ key, mode })}
        onDeploy={(key) => setDeployTarget({ keyId: key.id })}
      />

      <CreateKeyModal
        open={createMode !== null}
        mode={createMode ?? 'standard'}
        sshDir={status.ssh_dir}
        onClose={() => setCreateMode(null)}
        onRefresh={refresh}
        onCreated={(key, opts) => {
          setCreateMode(null);
          openKey(key.id, opts.autoRevealPassphrase);
        }}
      />

      <ExportKeyModal keyInfo={exportTarget} sshDir={status.ssh_dir} onClose={() => setExportTarget(null)} onRefresh={refresh} />

      <RotateKeyModal
        keyInfo={rotateTarget}
        onClose={() => setRotateTarget(null)}
        onChanged={refresh}
        onOpenKey={(id, auto) => openKey(id, auto)}
        onRequestVerify={(key) => {
          setRotateTarget(null);
          setPassTarget({ key, mode: 'verify' });
        }}
      />

      <PassphraseModal target={passTarget} onClose={() => setPassTarget(null)} onChanged={refresh} />

      <ChangeMasterPasswordModal open={masterOpen} onClose={() => setMasterOpen(false)} onChanged={refresh} />
      <AutoLockModal
        open={autoLockOpen}
        status={status}
        onClose={() => setAutoLockOpen(false)}
        onSaved={(st) => {
          setStatus(st);
          applyServerNow(st.now);
        }}
        onLockNow={(st) => handleUiLocked(st)}
      />
      <DeployKeyModal
        open={deployTarget !== null}
        presetKeyId={deployTarget?.keyId ?? null}
        presetHostId={deployTarget?.hostId ?? null}
        hosts={hosts}
        keys={keys}
        sshDir={status.ssh_dir}
        onClose={() => setDeployTarget(null)}
        onRefresh={refresh}
      />

      <McpApprovalGate unlocked={status.unlocked && !status.ui_locked} onChanged={() => void refresh()} onPendingChange={setMcpPending} />
      <SshHostKeyGate unlocked={status.unlocked && !status.ui_locked} onChanged={() => void refresh()} />
      <SshTakeoverGate unlocked={status.unlocked && !status.ui_locked} onChanged={() => void refresh()} onPendingChange={setSshTakeoverPending} />
      <HostMergeGate unlocked={status.unlocked && !status.ui_locked} onChanged={() => void refresh()} />

      <SshKeyImportModal
        open={sshKeyImportOpen}
        scan={scan}
        sshDir={status.ssh_dir}
        scanning={scanning}
        onClose={() => setSshKeyImportOpen(false)}
        onRescan={rescan}
        onRefresh={refresh}
        onOpenKey={(id) => {
          setSshKeyImportOpen(false);
          openKey(id);
        }}
      />

      <HostImportModal
        open={hostImportOpen}
        initialScan={hostScan}
        sshDir={status.ssh_dir}
        group={hostImportGroupId != null ? hostGroups.find((g) => g.id === hostImportGroupId) ?? null : null}
        onClose={() => {
          setHostImportOpen(false);
          setHostImportGroupId(null);
        }}
        onImported={refresh}
      />
    </div>
  );
}
