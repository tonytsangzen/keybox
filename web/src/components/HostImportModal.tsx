import { useEffect, useMemo, useState } from 'react';
import {
  CircleCheck,
  FileKey,
  Info,
  KeyRound,
  RefreshCw,
  Server,
  Upload,
} from 'lucide-react';
import { api, ApiError } from '../api';
import type { HostGroup, SshHostCandidate, SshHostImportResult, SshHostScan } from '../types';
import { Alert, EmptyState, Modal, Spinner, Toggle, cx, useToast } from './ui';

export function HostKeyBadge({ c }: { c: SshHostCandidate }) {
  if (c.key_action === 'bound' && c.key_name) {
    return c.key_active ? (
      <span className="chip-soft chip-moss">
        <KeyRound size={12} /> 已绑定「{c.key_name}」
      </span>
    ) : (
      <span className="chip-soft chip-warn">绑定密钥「{c.key_name}」已失效</span>
    );
  }
  if (c.key_action === 'will_import') {
    return (
      <span className="chip-soft chip-brass">
        <KeyRound size={12} /> 将一并导入密钥{c.key_encrypted ? '（已加密）' : '（无口令）'}
      </span>
    );
  }
  if (c.key_action === 'external') {
    return <span className="chip-soft chip-warn">密钥在 SSH 目录之外，导入后需手动绑定</span>;
  }
  return <span className="chip-soft chip-muted">未找到可用密钥，导入后可手动绑定</span>;
}

const keyOf = (c: SshHostCandidate) => `${c.source}::${c.alias}`;

interface Props {
  open: boolean;
  initialScan: SshHostScan | null;
  sshDir: string;
  group?: HostGroup | null;
  onClose: () => void;
  onImported: () => Promise<void>;
}

export function HostImportModal({ open, initialScan, sshDir, group = null, onClose, onImported }: Props) {
  const toast = useToast();
  const [scan, setScan] = useState<SshHostScan | null>(null);
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [importKeys, setImportKeys] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<SshHostImportResult | null>(null);

  const reload = async (showSpinner = true) => {
    if (showSpinner) setLoading(true);
    try {
      const s = await api.scanSshHosts();
      setScan(s);
      setSelected(new Set(s.candidates.filter((c) => !c.imported).map(keyOf)));
      setError('');
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '扫描 SSH 配置失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!open) return;
    setResult(null);
    setError('');
    setBusy(false);
    setImportKeys(true);
    setScan(initialScan);
    setSelected(new Set((initialScan?.candidates ?? []).filter((c) => !c.imported).map(keyOf)));
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const candidates = scan?.candidates ?? [];
  const configList = useMemo(() => candidates.filter((c) => c.source === 'config'), [candidates]);
  const knownList = useMemo(() => candidates.filter((c) => c.source === 'known_hosts'), [candidates]);
  const selectable = useMemo(() => candidates.filter((c) => !c.imported), [candidates]);
  const selectedCount = selectable.filter((c) => selected.has(keyOf(c))).length;
  const hasWillImport = configList.some((c) => c.key_action === 'will_import');

  const toggle = (c: SshHostCandidate) => {
    if (c.imported) return;
    setSelected((prev) => {
      const next = new Set(prev);
      const k = keyOf(c);
      if (next.has(k)) next.delete(k);
      else next.add(k);
      return next;
    });
  };

  const selectAll = () => setSelected(new Set(selectable.map(keyOf)));
  const selectNone = () => setSelected(new Set());

  const submit = async () => {
    if (busy) return;
    const items = selectable.filter((c) => selected.has(keyOf(c))).map((c) => ({ source: c.source, alias: c.alias }));
    if (!items.length) return;
    setBusy(true);
    setError('');
    try {
      const res = await api.importSshHosts({ items, import_keys: importKeys, ...(group ? { group_id: group.id } : {}) });
      await onImported();
      setResult(res);
      const unverified = res.imported_keys.filter((k) => k.has_passphrase && !k.passphrase_known).length;
      if (res.imported.length > 0) {
        const parts: string[] = [];
        if (res.imported_keys.length > 0) {
          parts.push(`一并导入 ${res.imported_keys.length} 把密钥${unverified > 0 ? `（${unverified} 把待验证口令）` : ''}`);
        }
        if (res.skipped.length > 0) parts.push(`跳过 ${res.skipped.length} 项`);
        toast({
          kind: res.skipped.length || res.warnings.length || unverified ? 'warning' : 'success',
          title: `已导入 ${res.imported.length} 台主机`,
          message: parts.join('；') || undefined,
        });
      } else {
        toast({ kind: 'error', title: '没有导入任何主机', message: res.skipped[0]?.message ?? res.warnings[0] ?? '请检查所选条目' });
      }
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '导入主机失败');
    } finally {
      setBusy(false);
    }
  };

  const unverifiedKeys = result ? result.imported_keys.filter((k) => k.has_passphrase && !k.passphrase_known) : [];

  const renderRow = (c: SshHostCandidate) => {
    const k = keyOf(c);
    const checked = selected.has(k) && !c.imported;
    return (
      <label key={k} className={cx('import-row', checked && 'import-row-selected', c.imported && 'import-row-imported')}>
        <input
          type="checkbox"
          className="check-input"
          checked={c.imported ? true : checked}
          disabled={c.imported}
          onChange={() => toggle(c)}
          aria-label={`选择 ${c.alias}`}
        />
        <span className={cx('host-source-icon', c.source === 'known_hosts' && 'host-source-known')}>
          <Server size={16} />
        </span>
        <div className="import-main">
          <div className="import-title-row">
            <span className="import-name mono">{c.alias}</span>
            {c.imported && (
              <span className="chip-soft chip-moss">
                <CircleCheck size={12} /> 已登记{c.existing_host_name ? `：${c.existing_host_name}` : ''}
              </span>
            )}
          </div>
          <div className="import-conn mono">
            {c.username}@{c.hostname}
            {c.port !== 22 ? `:${c.port}` : ''}
          </div>
          <div className="import-meta-line">
            {c.identity_file_label && (
              <span className="import-identity mono" title={c.identity_file}>
                <FileKey size={12} /> {c.identity_file_label}
              </span>
            )}
            <HostKeyBadge c={c} />
          </div>
        </div>
      </label>
    );
  };

  let footer;
  if (result) {
    footer = (
      <button type="button" className="btn btn-primary" onClick={onClose}>
        完成
      </button>
    );
  } else {
    footer = (
      <>
        <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
          取消
        </button>
        <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={busy || selectedCount === 0 || loading}>
          {busy ? <Spinner size={15} /> : <Upload size={15} />}
          导入所选{selectedCount > 0 ? ` · ${selectedCount}` : ''}
        </button>
      </>
    );
  }

  const foundAnySource = Boolean(scan && (scan.config_exists || scan.known_hosts_exists));

  return (
    <Modal
      open={open}
      title={result ? '主机导入完成' : '从 ~/.ssh 导入主机'}
      subtitle={
        result
          ? `已处理 ${result.imported.length + result.skipped.length} 项，主机列表已更新`
          : group
            ? `解析 ~/.ssh/config 与 known_hosts；导入的主机将加入分组「${group.name}」并关联 IdentityFile 引用的密钥。`
            : '解析 ~/.ssh/config 与 known_hosts，把已有主机登记到 Keymaker 并关联 IdentityFile 引用的密钥。'
      }
      icon={result ? <CircleCheck size={20} /> : <Server size={20} />}
      onClose={onClose}
      width={700}
      dismissible={!busy}
      footer={footer}
    >
      {result ? (
        <div className="stack-16">
          {result.imported.length > 0 ? (
            <Alert kind="success">
              <strong>已导入 {result.imported.length} 台主机</strong>
              {group && `，已加入分组「${group.name}」`}
              {result.imported_keys.length > 0 && `，并一并导入 ${result.imported_keys.length} 把密钥`}
              。可在「远程主机」中继续编辑或检测连接。
            </Alert>
          ) : (
            <Alert kind="error">
              <strong>没有导入任何主机</strong>
              <div className="mt-4">所选条目均被跳过，原因见下方。</div>
            </Alert>
          )}

          {result.imported.length > 0 && (
            <div className="import-result-list">
              {result.imported.map((h) => (
                <div key={h.id} className="import-result-item">
                  <span className="host-source-icon">
                    <Server size={15} />
                  </span>
                  <div className="import-result-main">
                    <div className="import-title-row">
                      <span className="import-name mono">{h.name}</span>
                      {h.key ? (
                        <span className={cx('chip-soft', h.key.active ? 'chip-moss' : 'chip-warn')}>
                          <KeyRound size={12} /> {h.key.active ? `已绑定「${h.key.name}」` : `密钥「${h.key.name}」已失效`}
                        </span>
                      ) : (
                        <span className="chip-soft chip-muted">未绑定密钥</span>
                      )}
                    </div>
                    <div className="import-conn mono">
                      {h.username}@{h.hostname}
                      {h.port !== 22 ? `:${h.port}` : ''}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}

          {unverifiedKeys.length > 0 && (
            <Alert kind="warning">
              <strong>{unverifiedKeys.length} 把加密密钥尚未验证口令</strong>
              <div className="mt-4">
                已一并导入并绑定到对应主机：{unverifiedKeys.map((k) => k.name).join('、')}。请前往密钥详情点击「验证并保存口令」，之后才能查看口令或轮换。
              </div>
            </Alert>
          )}

          {result.warnings.length > 0 && (
            <Alert kind="warning">
              <div className="warning-list-title">部分密钥未导入</div>
              <ul className="warning-list">
                {result.warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </Alert>
          )}

          {result.skipped.length > 0 && (
            <Alert kind="warning">
              <div className="warning-list-title">跳过 {result.skipped.length} 项</div>
              <ul className="warning-list">
                {result.skipped.map((s, i) => (
                  <li key={i}>
                    <span className="mono">{s.alias || '—'}</span>：{s.message}
                  </li>
                ))}
              </ul>
            </Alert>
          )}
        </div>
      ) : (
        <div className="stack-16">
          {error && <Alert kind="error">{error}</Alert>}

          <div className="import-scan-info">
            <div className="import-scan-path">
              <span className="mono">{sshDir}</span>
            </div>
            <div className="import-scan-chips">
              <span className={cx('chip-soft', scan?.config_exists ? 'chip-moss' : 'chip-muted')}>
                config {scan?.config_exists ? '已找到' : '未找到'}
              </span>
              <span className={cx('chip-soft', scan?.known_hosts_exists ? 'chip-moss' : 'chip-muted')}>
                known_hosts {scan?.known_hosts_exists ? '已找到' : '未找到'}
              </span>
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => void reload()} disabled={loading}>
                {loading ? <Spinner size={14} /> : <RefreshCw size={14} />}
                重新扫描
              </button>
            </div>
          </div>

          {loading && !scan ? (
            <div className="import-loading">
              <Spinner size={18} /> 正在解析 SSH 配置…
            </div>
          ) : candidates.length === 0 ? (
            <EmptyState
              compact
              icon={<Server size={22} />}
              title={foundAnySource ? '没有可导入的主机条目' : '还没有 SSH 配置或 known_hosts'}
              description={
                <>
                  在 <span className="mono">{sshDir}/config</span> 中定义 Host 条目（支持 HostName、User、Port、IdentityFile 与 Include），或先连接过主机生成 known_hosts，然后点击「重新扫描」。
                </>
              }
              action={
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => void reload()} disabled={loading}>
                  <RefreshCw size={14} /> 重新扫描
                </button>
              }
            />
          ) : (
            <>
              {selectable.length > 0 && (
                <div className="import-toolbar">
                  <span>
                    已选 <strong>{selectedCount}</strong> / {selectable.length} 项可导入
                  </span>
                  <div className="import-toolbar-actions">
                    <button type="button" className="link-btn" onClick={selectAll} disabled={selectedCount === selectable.length}>
                      全选
                    </button>
                    <button type="button" className="link-btn" onClick={selectNone} disabled={selectedCount === 0}>
                      清空
                    </button>
                  </div>
                </div>
              )}

              {configList.length > 0 && (
                <div className="import-group">
                  <div className="import-group-title">
                    来自 ~/.ssh/config <em>{configList.length}</em>
                  </div>
                  <div className="import-list">{configList.map(renderRow)}</div>
                </div>
              )}

              {knownList.length > 0 && (
                <div className="import-group">
                  <div className="import-group-title">
                    来自 known_hosts <em>{knownList.length}</em>
                    <span>缺少用户名与密钥信息，导入后可在主机页编辑完善</span>
                  </div>
                  <div className="import-list">{knownList.map(renderRow)}</div>
                </div>
              )}

              {configList.length > 0 && (
                <div className="import-options">
                  <Toggle
                    checked={importKeys}
                    onChange={setImportKeys}
                    label="同时导入 IdentityFile 引用的私钥"
                    description={
                      hasWillImport
                        ? '引用的私钥位于 SSH 目录且尚未入库时一并导入并绑定到主机；加密密钥未提供口令时会以「口令未验证」保存，可稍后在密钥详情中验证。'
                        : '引用的私钥都已入库或不在 SSH 目录中，本次导入无需额外导入密钥。'
                    }
                  />
                </div>
              )}
            </>
          )}

          <div className="import-note">
            <Info size={13} />
            只导入主机配置，不会修改 ~/.ssh/config 或 known_hosts。通配符 Host（如 *.example.com）、Match 块、哈希主机名与带 @ 标记的条目会被忽略。
          </div>
        </div>
      )}
    </Modal>
  );
}
