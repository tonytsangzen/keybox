import { useCallback, useEffect, useMemo, useState } from 'react';
import { Copy, Eye, EyeOff, FolderOpen, Lock, Pencil, Plus, RefreshCw, Search, ShieldCheck, Trash2, X } from 'lucide-react';
import { api, ApiError } from '../api';
import type { PasswordAuthPolicy, PasswordEntry, PasswordEntryPayload, PasswordGroup } from '../types';
import { Alert, ConfirmDialog, EmptyState, Field, HelpTip, Modal, PasswordInput, Spinner, cx, useToast } from '../components/ui';
import { formatDateTime } from '../lib/format';
import { usePersistedState } from '../lib/usePersistedState';

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

interface PasswordForm {
  name: string;
  account: string;
  password: string;
  url: string;
  groupId: string;
  notes: string;
  authPolicy: PasswordAuthPolicy;
}

const EMPTY_FORM: PasswordForm = {
  name: '',
  account: '',
  password: '',
  url: '',
  groupId: '',
  notes: '',
  authPolicy: 'deny',
};

const PASSWORD_AUTH_POLICY_OPTIONS: Array<{ value: PasswordAuthPolicy; label: string; hint: string }> = [
  { value: 'deny', label: '禁止', hint: '默认：直接拒绝 MCP 获取该密码' },
  { value: 'approve', label: '审批', hint: '每次获取都必须人工审批，不能被自动授权规则放行' },
  { value: 'allow', label: '允许', hint: '按条目授权自动放行 MCP 获取请求' },
];

function passwordAuthPolicyLabel(policy: PasswordAuthPolicy | undefined): string {
  if (policy === 'allow') return '允许';
  if (policy === 'approve') return '审批';
  return '禁止';
}
type GroupFilter = 'all' | 'ungrouped' | number;

export function PasswordsPage() {
  const toast = useToast();
  const [entries, setEntries] = useState<PasswordEntry[]>([]);
  const [groups, setGroups] = useState<PasswordGroup[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [query, setQuery] = usePersistedState<string>('passwords.query', '', (raw) =>
    typeof raw === 'string' ? raw.slice(0, 500) : '',
  );
  const [groupFilter, setGroupFilter] = usePersistedState<GroupFilter>('passwords.group', 'all', (raw) => {
    if (raw === 'all' || raw === 'ungrouped') return raw;
    return typeof raw === 'number' && Number.isInteger(raw) && raw > 0 ? raw : 'all';
  });
  const [revealed, setRevealed] = useState<Record<number, string>>({});
  const [revealingId, setRevealingId] = useState<number | null>(null);

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<PasswordEntry | null>(null);
  const [form, setForm] = useState<PasswordForm>(EMPTY_FORM);
  const [formError, setFormError] = useState('');
  const [formBusy, setFormBusy] = useState(false);

  const [confirmTarget, setConfirmTarget] = useState<{ entry: PasswordEntry; action: 'view' | 'copy' } | null>(null);
  const [confirmPassword, setConfirmPassword] = useState('');
  const [confirmError, setConfirmError] = useState('');
  const [confirmBusy, setConfirmBusy] = useState(false);

  const [deleting, setDeleting] = useState<PasswordEntry | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [newGroupName, setNewGroupName] = useState('');
  const [groupEditId, setGroupEditId] = useState<number | null>(null);
  const [groupEditName, setGroupEditName] = useState('');
  const [groupBusy, setGroupBusy] = useState(false);
  const [groupError, setGroupError] = useState('');
  const [deletingGroup, setDeletingGroup] = useState<PasswordGroup | null>(null);
  const [groupDeleteBusy, setGroupDeleteBusy] = useState(false);

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const [p, g] = await Promise.all([api.listPasswords(), api.listPasswordGroups()]);
      setEntries(p.entries);
      setGroups(g.groups);
      setGroupFilter((prev) => {
        if (prev === 'all' || prev === 'ungrouped') return prev;
        return g.groups.some((x) => x.id === prev) ? prev : 'all';
      });
      setLoadError('');
    } catch (e) {
      if (!silent) setLoadError(errorText(e, '无法加载账号密码保管箱'));
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    setRevealed({});
  }, [query, groupFilter]);

  const ungroupedCount = useMemo(() => entries.filter((e) => e.group_id == null).length, [entries]);

  const filtered = useMemo(() => {
    let list = entries;
    if (groupFilter === 'ungrouped') list = list.filter((e) => e.group_id == null);
    else if (typeof groupFilter === 'number') list = list.filter((e) => e.group_id === groupFilter);
    const q = query.trim().toLowerCase();
    if (!q) return list;
    return list.filter((e) =>
      [e.name, e.account, e.url, e.group?.name ?? '', e.notes].some((v) => v.toLowerCase().includes(q)),
    );
  }, [entries, query, groupFilter]);

  const openCreate = () => {
    setEditing(null);
    setForm({ ...EMPTY_FORM, groupId: typeof groupFilter === 'number' ? String(groupFilter) : '' });
    setFormError('');
    setFormOpen(true);
  };

  const openEdit = (entry: PasswordEntry) => {
    setEditing(entry);
    setForm({
      name: entry.name,
      account: entry.account,
      password: '',
      url: entry.url,
      groupId: entry.group_id != null ? String(entry.group_id) : '',
      notes: entry.notes,
      authPolicy: entry.auth_policy ?? 'deny',
    });
    setFormError('');
    setFormOpen(true);
  };

  const saveForm = async () => {
    if (formBusy) return;
    const name = form.name.trim();
    if (!name) {
      setFormError('请填写账号名称');
      return;
    }
    if (!editing && !form.password) {
      setFormError('请填写密码');
      return;
    }
    if (form.password.length > 4096) {
      setFormError('密码过长（最多 4096 个字符）');
      return;
    }
    setFormBusy(true);
    setFormError('');
    try {
      const payload: PasswordEntryPayload = {
        name,
        account: form.account.trim(),
        url: form.url.trim(),
        group_id: form.groupId ? Number(form.groupId) : null,
        notes: form.notes.trim(),
        auth_policy: form.authPolicy,
        ...(form.password ? { password: form.password } : {}),
      };
      if (editing) await api.updatePassword(editing.id, payload);
      else await api.createPassword(payload);
      toast({
        kind: 'success',
        title: editing ? '账号密码已更新' : '账号密码已保存',
        message: editing ? `已更新「${name}」` : `已加密保存「${name}」`,
      });
      setFormOpen(false);
      setEditing(null);
      setForm(EMPTY_FORM);
      await load(true);
    } catch (e) {
      setFormError(errorText(e, '保存账号密码失败'));
    } finally {
      setFormBusy(false);
    }
  };

  const confirmDelete = async () => {
    if (!deleting || deleteBusy) return;
    setDeleteBusy(true);
    try {
      await api.deletePassword(deleting.id);
      toast({ kind: 'success', title: '账号密码已删除', message: `已删除「${deleting.name}」` });
      setDeleting(null);
      await load(true);
    } catch (e) {
      toast({ kind: 'error', title: '删除失败', message: errorText(e, '请稍后重试') });
    } finally {
      setDeleteBusy(false);
    }
  };

  const openConfirm = (entry: PasswordEntry, action: 'view' | 'copy') => {
    setConfirmTarget({ entry, action });
    setConfirmPassword('');
    setConfirmError('');
  };

  const toggleReveal = (entry: PasswordEntry) => {
    if (revealingId === entry.id) return;
    if (revealed[entry.id] !== undefined) {
      setRevealed((prev) => {
        const next = { ...prev };
        delete next[entry.id];
        return next;
      });
      return;
    }
    openConfirm(entry, 'view');
  };

  const copyPassword = (entry: PasswordEntry) => {
    if (revealingId === entry.id) return;
    openConfirm(entry, 'copy');
  };

  const confirmReveal = async () => {
    if (!confirmTarget || confirmBusy) return;
    if (!confirmPassword) {
      setConfirmError('请输入主密码');
      return;
    }
    setConfirmBusy(true);
    setConfirmError('');
    try {
      const res = await api.revealPassword(confirmTarget.entry.id, confirmPassword);
      if (confirmTarget.action === 'view') {
        setRevealed((prev) => ({ ...prev, [confirmTarget.entry.id]: res.password }));
        toast({ kind: 'success', title: '二次确权通过', message: '已显示密码，可随时点击隐藏' });
      } else {
        await navigator.clipboard.writeText(res.password);
        toast({ kind: 'success', title: '二次确权通过', message: `已复制「${confirmTarget.entry.name}」的密码` });
      }
      setConfirmTarget(null);
      setConfirmPassword('');
    } catch (e) {
      setConfirmError(errorText(e, '二次确权失败，请重试'));
    } finally {
      setConfirmBusy(false);
    }
  };

  const copyAccount = async (entry: PasswordEntry) => {
    try {
      await navigator.clipboard.writeText(entry.account);
      toast({ kind: 'success', title: '账号已复制', message: entry.account });
    } catch {
      toast({ kind: 'error', title: '复制账号失败', message: '请检查剪贴板权限' });
    }
  };

  const createGroup = async () => {
    const name = newGroupName.trim();
    if (!name || groupBusy) return;
    setGroupBusy(true);
    setGroupError('');
    try {
      await api.createPasswordGroup(name);
      setNewGroupName('');
      toast({ kind: 'success', title: '分组已创建', message: `已创建「${name}」` });
      await load(true);
    } catch (e) {
      setGroupError(errorText(e, '创建分组失败'));
    } finally {
      setGroupBusy(false);
    }
  };

  const saveRenameGroup = async (id: number) => {
    const name = groupEditName.trim();
    if (!name || groupBusy) return;
    setGroupBusy(true);
    setGroupError('');
    try {
      await api.renamePasswordGroup(id, name);
      setGroupEditId(null);
      setGroupEditName('');
      toast({ kind: 'success', title: '分组已重命名', message: `已更新为「${name}」` });
      await load(true);
    } catch (e) {
      setGroupError(errorText(e, '重命名分组失败'));
    } finally {
      setGroupBusy(false);
    }
  };

  const confirmDeleteGroup = async () => {
    if (!deletingGroup || groupDeleteBusy) return;
    setGroupDeleteBusy(true);
    try {
      const res = await api.deletePasswordGroup(deletingGroup.id);
      toast({
        kind: 'success',
        title: '分组已删除',
        message: res.moved_entries > 0 ? `${res.moved_entries} 条账号已移至未分组` : `已删除「${deletingGroup.name}」`,
      });
      setDeletingGroup(null);
      await load(true);
    } catch (e) {
      toast({ kind: 'error', title: '删除分组失败', message: errorText(e, '请稍后重试') });
    } finally {
      setGroupDeleteBusy(false);
    }
  };

  return (
    <div className="page-stack">
      <div className="card pf-intro password-intro">
        <span className="pf-intro-icon"><Lock size={18} /></span>
        <div>
          <strong>
            账号密码保管箱
            <HelpTip label="密码箱说明" className="help-tip-inline">
              按分组集中保存账号、密码、地址与备注。所有敏感字段使用保险库密钥加密存储，仅解锁后可查看，密码不会写入日志。
              <br />
              查看或复制密码需要再次输入主密码验证。
              <br />
              MCP 获取授权策略为「禁止」的条目不会向 MCP 名称查询暴露，但仍会显示在本页面以供管理。
            </HelpTip>
          </strong>
          <p>集中保存账号与密码</p>
        </div>
        <div className="password-intro-actions">
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()} disabled={loading}>
            {loading ? <Spinner size={14} /> : <RefreshCw size={14} />} 刷新
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={openCreate}>
            <Plus size={14} /> 新增账号密码
          </button>
        </div>
      </div>

      <div className="password-group-bar">
        <button type="button" className={cx('password-group-chip', groupFilter === 'all' && 'active')} onClick={() => setGroupFilter('all')}>
          全部 <span>{entries.length}</span>
        </button>
        <button type="button" className={cx('password-group-chip', groupFilter === 'ungrouped' && 'active')} onClick={() => setGroupFilter('ungrouped')}>
          未分组 <span>{ungroupedCount}</span>
        </button>
        {groups.map((g) => (
          <button
            type="button"
            key={g.id}
            className={cx('password-group-chip', groupFilter === g.id && 'active')}
            onClick={() => setGroupFilter(g.id)}
          >
            {g.name} <span>{g.entry_count}</span>
          </button>
        ))}
        <button type="button" className="btn btn-secondary btn-sm password-group-manage" onClick={() => { setGroupModalOpen(true); setGroupError(''); }}>
          <FolderOpen size={13} /> 分组管理
        </button>
      </div>

      <div className="password-toolbar">
        <div className="password-search">
          <Search size={14} />
          <input
            className="input input-sm"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索名称、账号、地址、分组或备注"
            aria-label="搜索账号密码"
          />
        </div>
        <span className="password-count">{filtered.length} / {entries.length} 条</span>
      </div>

      {loadError && <Alert kind="error">{loadError}</Alert>}

      {loading ? (
        <div className="card"><div className="kube-empty-line"><Spinner size={16} /> 正在读取账号密码保管箱…</div></div>
      ) : entries.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<ShieldCheck size={26} />}
            title="还没有保存账号密码"
            description="新增账号后，密码会使用保险库密钥加密存储。"
            action={<button type="button" className="btn btn-primary" onClick={openCreate}><Plus size={15} /> 新增第一个账号</button>}
          />
        </div>
      ) : filtered.length === 0 ? (
        <div className="card"><div className="kube-empty-line">没有匹配的账号密码</div></div>
      ) : (
        <div className="password-grid">
          {filtered.map((entry) => {
            const isRevealed = revealed[entry.id] !== undefined;
            const busy = revealingId === entry.id;
            return (
              <article key={entry.id} className="card password-card">
                <div className="password-card-head">
                  <div className="password-card-title">
                    <span className="password-card-icon"><Lock size={15} /></span>
                    <div>
                      <strong>{entry.name}</strong>
                      <span className="password-card-account">{entry.account || '未填写账号'}</span>
                    </div>
                  </div>
                  <div className="password-card-actions">
                    <button type="button" className="icon-btn" title="编辑" aria-label={`编辑 ${entry.name}`} onClick={() => openEdit(entry)}>
                      <Pencil size={14} />
                    </button>
                    <button type="button" className="icon-btn icon-btn-danger" title="删除" aria-label={`删除 ${entry.name}`} onClick={() => setDeleting(entry)}>
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>
                <div className="password-card-meta">
                  {entry.group && <span className="password-tag">{entry.group.name}</span>}
                  <span
                    className={`password-tag password-auth-tag policy-${entry.auth_policy ?? 'deny'}`}
                    title={`MCP 获取授权策略：${passwordAuthPolicyLabel(entry.auth_policy)}`}
                  >
                    MCP 授权：{passwordAuthPolicyLabel(entry.auth_policy)}
                  </span>
                  {entry.url && <span className="password-url mono">{entry.url}</span>}
                </div>
                {entry.notes && <p className="password-note">{entry.notes}</p>}
                <div className="password-secret-row">
                  <code className={isRevealed ? 'password-secret mono' : 'password-secret password-secret-masked mono'}>
                    {isRevealed ? revealed[entry.id] : '••••••••••••'}
                  </code>
                  <div className="password-secret-actions">
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => void toggleReveal(entry)} disabled={busy}>
                      {busy ? <Spinner size={13} /> : isRevealed ? <EyeOff size={13} /> : <Eye size={13} />}
                      {isRevealed ? '隐藏' : '查看'}
                    </button>
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => void copyPassword(entry)} disabled={busy}>
                      <Copy size={13} /> 复制密码
                    </button>
                    {entry.account && (
                      <button type="button" className="btn btn-ghost btn-sm" onClick={() => void copyAccount(entry)}>
                        <Copy size={13} /> 复制账号
                      </button>
                    )}
                  </div>
                </div>
                <div className="password-card-foot">
                  更新于 {formatDateTime(entry.updated_at)}
                  {entry.mcp_access && (entry.mcp_access.request_count > 0 || entry.mcp_access.retrieved_count > 0) && (
                    <span className="password-mcp-stats" title={entry.mcp_access.last_requested_at ? `最近请求：${formatDateTime(entry.mcp_access.last_requested_at)}` : undefined}>
                      · MCP 请求 {entry.mcp_access.request_count} 次 / 获取 {entry.mcp_access.retrieved_count} 次
                      <HelpTip label="MCP 密码箱请求记录">
                        记录 MCP 请求与获取该密码的次数及时间，用于评估当前密码安全等级；请求者身份不落盘、不记录。
                      </HelpTip>
                    </span>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      )}

      <Modal
        open={formOpen}
        title={editing ? '编辑账号密码' : '新增账号密码'}
        subtitle={editing ? '留空密码表示保持原密码不变；所有字段会加密保存。' : '密码使用保险库密钥加密保存，不会写入日志。'}
        icon={<Lock size={19} />}
        onClose={() => { if (!formBusy) setFormOpen(false); }}
        dismissible={!formBusy}
        width={560}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setFormOpen(false)} disabled={formBusy}>取消</button>
            <button type="button" className="btn btn-primary" onClick={() => void saveForm()} disabled={formBusy}>
              {formBusy ? <Spinner size={14} /> : <ShieldCheck size={14} />} {editing ? '保存修改' : '保存账号密码'}
            </button>
          </>
        }
      >
        <div className="form-sections">
          <div className="form-grid-2">
            <Field label="名称" hint="例如 GitHub、公司 VPN">
              <input
                className="input"
                value={form.name}
                onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
                maxLength={120}
                placeholder="账号用途或站点名称"
                disabled={formBusy}
                autoFocus
              />
            </Field>
            <Field label="分组">
              <div className="password-group-select">
                <select
                  className="input"
                  value={form.groupId}
                  onChange={(e) => setForm((f) => ({ ...f, groupId: e.target.value }))}
                  disabled={formBusy}
                  aria-label="所属分组"
                >
                  <option value="">未分组</option>
                  {groups.map((g) => (
                    <option key={g.id} value={String(g.id)}>{g.name}</option>
                  ))}
                </select>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  title="管理分组"
                  onClick={() => { setFormOpen(false); setGroupModalOpen(true); setGroupError(''); }}
                  disabled={formBusy}
                >
                  <FolderOpen size={13} />
                </button>
              </div>
            </Field>
          </div>
          <Field label="账号" optional>
            <input
              className="input mono"
              value={form.account}
              onChange={(e) => setForm((f) => ({ ...f, account: e.target.value }))}
              maxLength={200}
              placeholder="用户名、邮箱或登录账号"
              autoComplete="off"
              disabled={formBusy}
            />
          </Field>
          <Field label="密码" hint={editing ? '留空保持不变；填写新值将覆盖原密码' : '必填，最多 4096 个字符'}>
            <PasswordInput
              value={form.password}
              onChange={(v) => setForm((f) => ({ ...f, password: v }))}
              placeholder={editing ? '留空保持原密码' : '输入密码'}
              autoComplete="new-password"
              disabled={formBusy}
              ariaLabel="账号密码"
            />
          </Field>
          <Field label="地址" optional>
            <input
              className="input mono"
              value={form.url}
              onChange={(e) => setForm((f) => ({ ...f, url: e.target.value }))}
              maxLength={500}
              placeholder="https://example.com 或服务器地址"
              autoComplete="off"
              disabled={formBusy}
            />
          </Field>
          <Field
            label="MCP 获取授权策略"
            hint={PASSWORD_AUTH_POLICY_OPTIONS.find((x) => x.value === form.authPolicy)?.hint}
            help={
              <>
                控制 MCP 的 <code>get_password</code> 工具能否获取该密码，默认「禁止」。
                <br />
                「审批」：每次请求都进入人工审批，且不能被指纹自动授权规则自动放行。
                <br />
                「允许」：按本条目的策略自动放行（界面锁定时仍需先解锁确认）。
                <br />
                该策略仅作用于密码获取，独立于主机/分组的风险授权策略；查看/复制密码仍需主密码二次确权。
              </>
            }
          >
            <select
              className="input"
              value={form.authPolicy}
              onChange={(e) => setForm((f) => ({ ...f, authPolicy: e.target.value as PasswordAuthPolicy }))}
              disabled={formBusy}
              aria-label="MCP 获取授权策略"
            >
              {PASSWORD_AUTH_POLICY_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </select>
          </Field>
          <Field label="备注" optional>
            <textarea
              className="input password-notes"
              rows={3}
              value={form.notes}
              onChange={(e) => setForm((f) => ({ ...f, notes: e.target.value }))}
              maxLength={4000}
              placeholder="补充说明（可选）"
              disabled={formBusy}
            />
          </Field>
          {formError && <Alert kind="error">{formError}</Alert>}
        </div>
      </Modal>

      <Modal
        open={confirmTarget !== null}
        title="二次确权"
        subtitle={confirmTarget ? `即将${confirmTarget.action === 'view' ? '查看' : '复制'}「${confirmTarget.entry.name}」的密码，请输入主密码确认身份。` : ''}
        icon={<ShieldCheck size={19} />}
        onClose={() => { if (!confirmBusy) { setConfirmTarget(null); setConfirmPassword(''); setConfirmError(''); } }}
        dismissible={!confirmBusy}
        width={440}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => { setConfirmTarget(null); setConfirmPassword(''); setConfirmError(''); }} disabled={confirmBusy}>取消</button>
            <button type="button" className="btn btn-primary" onClick={() => void confirmReveal()} disabled={confirmBusy || !confirmPassword}>
              {confirmBusy ? <Spinner size={14} /> : <ShieldCheck size={14} />} {confirmTarget?.action === 'copy' ? '确认复制' : '确认查看'}
            </button>
          </>
        }
      >
        <div className="form-sections">
          <Field label="主密码" hint="验证通过后才会解密返回密码；失败会触发解锁退避限制。">
            <PasswordInput
              value={confirmPassword}
              onChange={(v) => { setConfirmPassword(v); if (confirmError) setConfirmError(''); }}
              placeholder="输入当前主密码"
              autoFocus
              autoComplete="current-password"
              disabled={confirmBusy}
              ariaLabel="确认主密码"
              onEnter={() => void confirmReveal()}
            />
          </Field>
          {confirmError && <Alert kind="error">{confirmError}</Alert>}
        </div>
      </Modal>

      <ConfirmDialog
        open={deleting !== null}
        title="删除账号密码"
        message={deleting ? `确定删除「${deleting.name}」的账号密码吗？删除后无法恢复。` : ''}
        confirmLabel="删除"
        danger
        busy={deleteBusy}
        onConfirm={() => void confirmDelete()}
        onClose={() => { if (!deleteBusy) setDeleting(null); }}
      />

      <Modal
        open={groupModalOpen}
        title="密码箱分组管理"
        subtitle="分组用于整理账号密码；重命名会自动同步条目，删除分组后条目移至未分组。"
        icon={<FolderOpen size={19} />}
        onClose={() => { if (!groupBusy) setGroupModalOpen(false); }}
        dismissible={!groupBusy}
        width={480}
        footer={<button type="button" className="btn btn-secondary" onClick={() => setGroupModalOpen(false)} disabled={groupBusy}>关闭</button>}
      >
        <div className="password-group-modal">
          <div className="password-group-create">
            <input
              className="input"
              value={newGroupName}
              onChange={(e) => { setNewGroupName(e.target.value); if (groupError) setGroupError(''); }}
              onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); void createGroup(); } }}
              maxLength={40}
              placeholder="新分组名称"
              disabled={groupBusy}
              aria-label="新分组名称"
            />
            <button type="button" className="btn btn-primary btn-sm" onClick={() => void createGroup()} disabled={groupBusy || !newGroupName.trim()}>
              <Plus size={14} /> 新建
            </button>
          </div>
          {groupError && <Alert kind="error">{groupError}</Alert>}
          <div className="password-group-list">
            {groups.length === 0 ? (
              <div className="kube-empty-line">暂无分组，可在上方输入名称新建</div>
            ) : groups.map((g) => (
              <div key={g.id} className="password-group-row">
                {groupEditId === g.id ? (
                  <>
                    <input
                      className="input input-sm"
                      value={groupEditName}
                      onChange={(e) => setGroupEditName(e.target.value)}
                      onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); void saveRenameGroup(g.id); } }}
                      maxLength={40}
                      autoFocus
                      disabled={groupBusy}
                      aria-label="重命名分组"
                    />
                    <div className="password-group-row-actions">
                      <button type="button" className="btn btn-primary btn-sm" onClick={() => void saveRenameGroup(g.id)} disabled={groupBusy || !groupEditName.trim()}>保存</button>
                      <button type="button" className="btn btn-ghost btn-sm" onClick={() => { setGroupEditId(null); setGroupEditName(''); }} disabled={groupBusy}><X size={13} /></button>
                    </div>
                  </>
                ) : (
                  <>
                    <div className="password-group-row-name">
                      <FolderOpen size={14} />
                      <strong>{g.name}</strong>
                      <span>{g.entry_count} 条</span>
                    </div>
                    <div className="password-group-row-actions">
                      <button type="button" className="btn btn-ghost btn-sm" onClick={() => { setGroupEditId(g.id); setGroupEditName(g.name); setGroupError(''); }} disabled={groupBusy}>
                        <Pencil size={13} /> 重命名
                      </button>
                      <button type="button" className="btn btn-ghost btn-sm password-group-delete" onClick={() => setDeletingGroup(g)} disabled={groupBusy}>
                        <Trash2 size={13} /> 删除
                      </button>
                    </div>
                  </>
                )}
              </div>
            ))}
          </div>
        </div>
      </Modal>

      <ConfirmDialog
        open={deletingGroup !== null}
        title="删除密码箱分组"
        message={deletingGroup ? `确定删除分组「${deletingGroup.name}」吗？组内 ${deletingGroup.entry_count} 条账号密码会移至未分组，不会被删除。` : ''}
        confirmLabel="删除分组"
        danger
        busy={groupDeleteBusy}
        onConfirm={() => void confirmDeleteGroup()}
        onClose={() => { if (!groupDeleteBusy) setDeletingGroup(null); }}
      />
    </div>
  );
}
