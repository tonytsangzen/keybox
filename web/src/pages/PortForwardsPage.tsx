import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  CircleAlert,
  CircleStop,
  Network,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Server,
  Trash2,
  Waypoints,
} from 'lucide-react';
import { api, ApiError } from '../api';
import type { HostInfo, PortForwardInfo } from '../types';
import { Alert, ConfirmDialog, EmptyState, Field, HelpTip, Modal, Spinner, Toggle, cx, useToast } from '../components/ui';
import { formatDateTime } from '../lib/format';

interface PortForwardsPageProps {
  hosts: HostInfo[];
  presetHostId?: number | null;
  onPresetConsumed?: () => void;
  onGoHosts: () => void;
  onGoKubernetes?: () => void;
}

interface ForwardForm {
  name: string;
  via_host_id: number | null;
  local_port: string;
  remote_host: string;
  remote_port: string;
  auto_start: boolean;
}

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

export function PortForwardsPage({
  hosts,
  presetHostId,
  onPresetConsumed,
  onGoHosts,
  onGoKubernetes,
}: PortForwardsPageProps) {
  const toast = useToast();
  const [forwards, setForwards] = useState<PortForwardInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [busyId, setBusyId] = useState<number | null>(null);
  const [deleting, setDeleting] = useState<PortForwardInfo | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  const [formOpen, setFormOpen] = useState(false);
  const [editId, setEditId] = useState<number | null>(null);
  const [form, setForm] = useState<ForwardForm>({
    name: '',
    via_host_id: null,
    local_port: '',
    remote_host: '',
    remote_port: '',
    auto_start: false,
  });
  const [startAfterSave, setStartAfterSave] = useState(true);
  const [formError, setFormError] = useState('');
  const [formBusy, setFormBusy] = useState(false);

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const res = await api.listPortForwards();
      setForwards(res.forwards);
      setLoadError('');
    } catch (e) {
      if (!silent) setLoadError(errorText(e, '无法加载端口映射'));
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(true), 1000);
    return () => window.clearInterval(timer);
  }, [load]);

  const hostById = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);

  const openCreate = useCallback(
    (presetHost?: HostInfo | null) => {
      const host = presetHost ?? hosts[0] ?? null;
      setEditId(null);
      setForm({
        name: host ? `${host.name} 端口映射` : '',
        via_host_id: host ? host.id : null,
        local_port: host ? String(host.kind === 'kubernetes' ? 16443 : 2222) : '',
        remote_host: host ? '127.0.0.1' : '',
        remote_port: host ? String(host.kind === 'kubernetes' ? 6443 : host.port) : '',
        auto_start: false,
      });
      setStartAfterSave(true);
      setFormError('');
      setFormOpen(true);
    },
    [hosts],
  );

  useEffect(() => {
    if (presetHostId == null) return;
    const host = hosts.find((h) => h.id === presetHostId) ?? null;
    openCreate(host);
    onPresetConsumed?.();
  }, [presetHostId, hosts, openCreate, onPresetConsumed]);

  const openEdit = (rule: PortForwardInfo) => {
    setEditId(rule.id);
    setForm({
      name: rule.name,
      via_host_id: rule.via_host_id,
      local_port: String(rule.local_port),
      remote_host: rule.remote_host,
      remote_port: String(rule.remote_port),
      auto_start: Boolean(rule.auto_start),
    });
    setStartAfterSave(rule.runtime.running);
    setFormError('');
    setFormOpen(true);
  };

  const toggleForward = async (rule: PortForwardInfo) => {
    if (busyId !== null) return;
    setBusyId(rule.id);
    try {
      if (rule.runtime.running) {
        await api.stopPortForward(rule.id);
        toast({ kind: 'info', title: '端口映射已停止', message: `127.0.0.1:${rule.local_port} 已停止监听` });
      } else {
        await api.startPortForward(rule.id);
        toast({
          kind: 'success',
          title: '端口映射已启动',
          message: `127.0.0.1:${rule.local_port} → ${rule.remote_host}:${rule.remote_port}（经 ${rule.via_host_name}）`,
        });
      }
      await load(true);
    } catch (e) {
      toast({
        kind: 'error',
        title: rule.runtime.running ? '停止端口映射失败' : '启动端口映射失败',
        message: errorText(e, '请稍后重试'),
      });
      await load(true);
    } finally {
      setBusyId(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleting || deleteBusy) return;
    setDeleteBusy(true);
    try {
      await api.deletePortForward(deleting.id);
      toast({
        kind: 'success',
        title: '端口映射已删除',
        message: deleting.runtime.running ? '运行中的隧道已停止，并移除了该规则' : `已移除规则「${deleting.name}」`,
      });
      setDeleting(null);
      await load(true);
    } catch (e) {
      toast({ kind: 'error', title: '删除端口映射失败', message: errorText(e, '请稍后重试') });
    } finally {
      setDeleteBusy(false);
    }
  };

  const submitForm = async () => {
    if (formBusy) return;
    setFormError('');
    const name = form.name.trim();
    const localPort = Number(form.local_port);
    const remotePort = Number(form.remote_port);
    const remoteHost = form.remote_host.trim();
    if (!name) return setFormError('请填写端口映射名称');
    if (form.via_host_id == null) return setFormError('请选择用于转发的 SSH 主机 / 跳板机');
    if (!Number.isInteger(localPort) || localPort < 1 || localPort > 65535) return setFormError('本地端口需为 1 到 65535 之间的整数');
    if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) return setFormError('目标端口需为 1 到 65535 之间的整数');
    if (!remoteHost) return setFormError('请填写目标主机地址');
    if (/\s/.test(remoteHost) || /[\\/]/.test(remoteHost)) return setFormError('目标主机地址不能包含空格、斜杠等字符');

    const payload = {
      name,
      via_host_id: form.via_host_id,
      local_port: localPort,
      remote_host: remoteHost,
      remote_port: remotePort,
      auto_start: form.auto_start,
    };
    setFormBusy(true);
    try {
      let ruleId = editId;
      if (editId != null) {
        await api.updatePortForward(editId, payload);
      } else {
        const created = await api.createPortForward(payload);
        ruleId = created.forward.id;
        setEditId(ruleId);
      }
      if (startAfterSave && ruleId != null) {
        try {
          await api.startPortForward(ruleId);
        } catch (e) {
          await load(true);
          setFormError(`规则已保存，但启动失败：${errorText(e, '请检查主机连通性与凭据')}`);
          return;
        }
      }
      await load(true);
      toast({
        kind: 'success',
        title: editId != null ? '端口映射已更新' : '端口映射已创建',
        message: startAfterSave
          ? `127.0.0.1:${localPort} → ${remoteHost}:${remotePort} 已就绪`
          : `${name} 已保存（未启动）`,
      });
      setFormOpen(false);
    } catch (e) {
      setFormError(errorText(e, '保存端口映射失败'));
      await load(true);
    } finally {
      setFormBusy(false);
    }
  };

  const runningCount = forwards.filter((f) => f.runtime.running).length;
  const editingRule = editId != null ? forwards.find((f) => f.id === editId) ?? null : null;
  const selectedVia = form.via_host_id != null ? hostById.get(form.via_host_id) ?? null : null;
  const viaHint = selectedVia
    ? selectedVia.uses_jump && selectedVia.jump_chain.length > 0
      ? `将自动经跳板链 ${selectedVia.jump_chain.map((c) => c.name).join(' → ')} → ${selectedVia.name} 建立 SSH 连接，再从该主机网络转发。`
      : selectedVia.is_jump
        ? '该主机是跳板机：将直接通过它转发到目标地址（无需先登录目标主机）。'
        : '将先通过 SSH 登录该主机，再从它的网络访问目标地址；可把目标设为 127.0.0.1 访问该主机本机服务。'
    : '选择一台可 SSH 登录的主机作为跳板 / 转发节点。';

  const canSubmit = !formBusy;

  return (
    <div className="page-stack">
      <div className="page-actions">
        <div className="page-actions-info">
          <strong>{forwards.length}</strong> 条端口映射
          {forwards.length > 0 && (
            <span className="page-actions-sub">
              · {runningCount} 个运行中 · 全部仅监听 <code>127.0.0.1</code>
            </span>
          )}
        </div>
        <div className="page-actions-right">
          <button type="button" className="icon-btn" onClick={() => void load()} title="刷新端口映射" aria-label="刷新端口映射">
            {loading ? <Spinner size={15} /> : <RefreshCw size={16} />}
          </button>
          {onGoKubernetes && (
            <button type="button" className="btn btn-secondary" onClick={onGoKubernetes}>
              <Network size={15} /> Kubernetes 集群
            </button>
          )}
          <button type="button" className="btn btn-primary" onClick={() => openCreate()}>
            <Plus size={16} /> 新建端口映射
          </button>
        </div>
      </div>

      <div className="card pf-intro">
        <span className="pf-intro-icon">
          <Network size={18} />
        </span>
        <div>
          <strong>
            SSH 本地端口映射
            <HelpTip label="端口映射说明" className="help-tip-inline">
              把本机 <code>127.0.0.1:&lt;本地端口&gt;</code> 经 SSH 主机（或跳板链）转发到远端地址，适合访问仅内网可达的 Kubelet、K8s API、数据库或 Web 服务。
              <br />
              隧道由内建 libssh2 客户端维护，关闭页面不会中断；锁定保险库会停止全部隧道。只监听本机回环地址，不暴露到局域网或公网。
              <br />
              每个入站连接使用所选主 SSH 凭据建立加密隧道；运行日志只记录规则变更，不记录转发数据。
            </HelpTip>
          </strong>
          <p>本机回环转发到内网服务</p>
        </div>
      </div>

      {loadError && <Alert kind="error">{loadError}</Alert>}

      {hosts.length === 0 && !loading ? (
        <div className="card">
          <EmptyState
            icon={<Server size={26} />}
            title="还没有可用的 SSH 主机"
            description="端口映射需要一台可 SSH 登录的主机作为转发节点。"
            action={
              <button type="button" className="btn btn-primary" onClick={onGoHosts}>
                <Plus size={16} /> 前往远程主机
              </button>
            }
          />
        </div>
      ) : forwards.length === 0 && !loading ? (
        <div className="card">
          <EmptyState
            icon={<Network size={26} />}
            title="还没有 SSH 端口映射"
            description="创建一条映射，把本地端口安全地转发到内网服务；可从主机卡片一键预填节点地址，也可以在这里自由指定跳板机、目标主机与端口。"
            action={
              <div className="empty-actions">
                <button type="button" className="btn btn-primary" onClick={() => openCreate()}>
                  <Plus size={16} /> 新建端口映射
                </button>
                {onGoKubernetes && (
                  <button type="button" className="btn btn-secondary" onClick={onGoKubernetes}>
                    <Network size={15} /> 查看 Kubernetes 集群
                  </button>
                )}
              </div>
            }
          />
        </div>
      ) : (
        <div className="pf-grid">
          {forwards.map((rule) => {
            const rt = rule.runtime;
            const running = rt.running;
            const viaHost = hostById.get(rule.via_host_id);
            const busy = busyId === rule.id;
            return (
              <article key={rule.id} className={cx('card', 'pf-card', running && 'pf-card-running')} data-forward-id={rule.id} data-running={running ? 'true' : 'false'}>
                <div className="pf-card-head">
                  <span className={cx('pf-status-dot', running && 'is-running')} title={running ? '运行中' : '已停止'} />
                  <div className="pf-card-title">
                    <h3 title={rule.name}>{rule.name}</h3>
                    <span className="pf-via" title={`SSH 主机：${rule.via_host_name}`}>
                      {viaHost?.is_jump || viaHost?.uses_jump ? <Waypoints size={12} /> : <Server size={12} />} 经 {rule.via_host_name}
                      {viaHost?.uses_jump && viaHost.jump_chain.length > 0 ? `（${viaHost.jump_chain.map((c) => c.name).join(' → ')} → ${viaHost.name}）` : viaHost?.is_jump ? '（跳板机）' : ''}
                    </span>
                  </div>
                  <span className={cx('pf-status-pill', running && 'is-running')}>
                    {running ? (
                      <>
                        <span className="pf-status-dot is-running" /> 运行中
                      </>
                    ) : rule.auto_start ? (
                      '等待恢复'
                    ) : (
                      '已停止'
                    )}
                  </span>
                  {rule.auto_start && (
                    <span className="pf-status-pill is-running" title="持久映射：断线或重启后自动恢复">
                      持久
                    </span>
                  )}
                </div>

                <div className="pf-mapping">
                  <div className="pf-endpoint">
                    <span className="pf-endpoint-label">本地监听</span>
                    <code>127.0.0.1:{rule.local_port}</code>
                  </div>
                  <ArrowRight size={16} className="pf-mapping-arrow" />
                  <div className="pf-endpoint">
                    <span className="pf-endpoint-label">转发目标</span>
                    <code>
                      {rule.remote_host}:{rule.remote_port}
                    </code>
                  </div>
                </div>

                <div className="pf-meta-row">
                  <span>
                    活动连接 <strong>{rt.active_connections}</strong> · 累计 <strong>{rt.total_connections}</strong>
                  </span>
                  {rt.started_at != null && running && <span>启动于 {formatDateTime(rt.started_at)}</span>}
                  {(rt.reconnect_count ?? 0) > 0 && (
                    <span title={rt.last_recovered_at ? `最近恢复于 ${formatDateTime(rt.last_recovered_at)}` : undefined}>
                      自动恢复 <strong>{rt.reconnect_count}</strong> 次
                    </span>
                  )}
                </div>

                {rt.last_error && (
                  <div className="pf-error" title={rt.last_error}>
                    <CircleAlert size={13} /> {rt.last_error}
                  </div>
                )}

                <div className="pf-card-actions">
                  <button
                    type="button"
                    className={cx('btn btn-sm', running ? 'btn-secondary' : 'btn-primary')}
                    onClick={() => void toggleForward(rule)}
                    disabled={busy}
                    aria-label={running ? `停止端口映射 ${rule.name}` : `启动端口映射 ${rule.name}`}
                  >
                    {busy ? <Spinner size={14} /> : running ? <CircleStop size={14} /> : <Play size={14} />}
                    {busy ? '处理中…' : running ? '停止' : '启动'}
                  </button>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => openEdit(rule)} disabled={busy} aria-label={`编辑端口映射 ${rule.name}`}>
                    <Pencil size={13} /> 编辑
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm btn-ghost-danger"
                    onClick={() => setDeleting(rule)}
                    disabled={busy}
                    aria-label={`删除端口映射 ${rule.name}`}
                  >
                    <Trash2 size={13} /> 删除
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}

      <Modal
        open={formOpen}
        title={editId != null ? '编辑端口映射' : '新建端口映射'}
        subtitle="本机监听 127.0.0.1:<本地端口>，经所选 SSH 主机（及其跳板链）转发到目标地址与端口。"
        icon={<Network size={19} />}
        onClose={() => {
          if (!formBusy) setFormOpen(false);
        }}
        width={560}
        dismissible={!formBusy}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setFormOpen(false)} disabled={formBusy}>
              取消
            </button>
            <button type="button" className="btn btn-primary" onClick={() => void submitForm()} disabled={!canSubmit}>
              {formBusy ? <Spinner size={15} /> : <Play size={15} />}
              {formBusy ? '正在保存…' : startAfterSave ? '保存并启动' : '保存'}
            </button>
          </>
        }
      >
        <div className="form-sections pf-form">
          <Field label="映射名称">
            <input
              className="input"
              value={form.name}
              onChange={(e) => {
                setForm({ ...form, name: e.target.value });
                setFormError('');
              }}
              placeholder="例如：K8s API · kube-node-1"
              maxLength={80}
              disabled={formBusy}
              aria-label="映射名称"
              autoFocus
            />
          </Field>

          <Field label="SSH 主机 / 跳板机" hint={viaHint}>
            <select
              className="select"
              value={form.via_host_id ?? ''}
              onChange={(e) => {
                const id = Number(e.target.value);
                setForm({ ...form, via_host_id: id });
                setFormError('');
              }}
              disabled={formBusy}
              aria-label="SSH 主机 / 跳板机"
            >
              {hosts.length === 0 && <option value="">没有可用主机</option>}
              {hosts.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.name}（{h.username}@{h.hostname}:{h.port}）
                  {h.is_jump ? ' · 跳板机' : ''}
                  {h.uses_jump ? ' · 经跳板链' : ''}
                  {h.kind === 'kubernetes' ? ' · Kubernetes' : ''}
                </option>
              ))}
            </select>
          </Field>

          <div className="grid-host">
            <Field label="本地监听端口" hint="仅监听 127.0.0.1">
              <input
                className="input mono"
                value={form.local_port}
                onChange={(e) => {
                  setForm({ ...form, local_port: e.target.value.replace(/[^\d]/g, '') });
                  setFormError('');
                }}
                placeholder="例如 16443"
                inputMode="numeric"
                maxLength={5}
                disabled={formBusy}
                aria-label="本地端口"
              />
            </Field>
            <Field label="目标端口">
              <input
                className="input mono"
                value={form.remote_port}
                onChange={(e) => {
                  setForm({ ...form, remote_port: e.target.value.replace(/[^\d]/g, '') });
                  setFormError('');
                }}
                placeholder="例如 6443"
                inputMode="numeric"
                maxLength={5}
                disabled={formBusy}
                aria-label="目标端口"
              />
            </Field>
          </div>

          <Field label="目标主机地址" hint="从所选 SSH 主机（及其跳板链）的网络视角解析；填 127.0.0.1 表示该主机自身。">
            <input
              className="input mono"
              value={form.remote_host}
              onChange={(e) => {
                setForm({ ...form, remote_host: e.target.value });
                setFormError('');
              }}
              placeholder="例如 127.0.0.1、10.0.0.5 或 k8s.internal"
              maxLength={253}
              spellCheck={false}
              autoComplete="off"
              disabled={formBusy}
              aria-label="目标主机地址"
            />
          </Field>

          <Toggle
            checked={form.auto_start}
            onChange={(v) => setForm((prev) => ({ ...prev, auto_start: v }))}
            disabled={formBusy}
            label="持久映射（断线 / 重启后自动恢复）"
            description="开启后映射规则会持续保持运行：网络断开、连接失败或应用重启后自动重试并恢复转发；停止映射会关闭此开关。"
          />

          <div className="pf-preview">
            <div className="pf-preview-map">
              <code>127.0.0.1:{form.local_port || '…'}</code>
              <ArrowRight size={14} />
              <code>
                {form.remote_host.trim() || '…'}:{form.remote_port || '…'}
              </code>
            </div>
            <div className="pf-preview-via">
              {selectedVia ? (
                <>
                  {selectedVia.is_jump || selectedVia.uses_jump ? <Waypoints size={13} /> : <Server size={13} />} 经 {selectedVia.name}
                  {selectedVia.uses_jump && selectedVia.jump_chain.length > 0
                    ? `（跳板链：${selectedVia.jump_chain.map((c) => c.name).join(' → ')} → ${selectedVia.name}）`
                    : selectedVia.is_jump
                      ? '（跳板机直转）'
                      : ''}
                </>
              ) : (
                '尚未选择 SSH 主机'
              )}
            </div>
          </div>

          <div className="deploy-bind-box">
            <Toggle
              checked={startAfterSave}
              onChange={setStartAfterSave}
              disabled={formBusy}
              label={editId != null ? '保存后立即启动（如原本在运行则重启）' : '创建后立即启动'}
              description={
                startAfterSave
                  ? '保存后会先验证主机凭据与连接，再在 127.0.0.1 上开始监听；编辑已有运行中的规则会先停止旧隧道。'
                  : '仅保存规则，稍后在列表中手动启动。'
              }
            />
          </div>

          {editingRule && editingRule.runtime.running && (
            <Alert kind="info">该映射当前正在运行；保存修改会先停止现有隧道，再按上方选项决定是否重新启动。</Alert>
          )}
          {formError && (
            <Alert kind="error">
              <span>{formError}</span>
            </Alert>
          )}
        </div>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleting)}
        danger
        busy={deleteBusy}
        icon={<Trash2 size={20} />}
        title="删除这条端口映射？"
        confirmLabel="删除端口映射"
        message={
          deleting ? (
            <div className="stack-12">
              <p>
                <strong>{deleting.name}</strong>：<code>127.0.0.1:{deleting.local_port}</code> →{' '}
                <code>
                  {deleting.remote_host}:{deleting.remote_port}
                </code>
                （经 {deleting.via_host_name}）
              </p>
              {deleting.runtime.running && <p className="danger-text">该隧道正在运行，删除前会先停止监听并断开活动连接。</p>}
              <p className="muted">只删除 Keybox 中的端口映射规则，不会修改远端服务器或本机其他配置。</p>
            </div>
          ) : null
        }
        onClose={() => setDeleting(null)}
        onConfirm={() => void confirmDelete()}
      />
    </div>
  );
}
