import { useState } from 'react';
import { Globe, Network, Pencil, Plus, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { api, ApiError } from '../api';
import type { ProxyInfo, ProxyPayload, ProxyProtocol } from '../types';
import { Alert, ConfirmDialog, EmptyState, Field, HelpTip, Modal, PasswordInput, Spinner, cx, useToast } from '../components/ui';
import { formatDateTime } from '../lib/format';

const PROTOCOLS: Array<{ value: ProxyProtocol; label: string; hint: string }> = [
  { value: 'http', label: 'HTTP CONNECT', hint: 'HTTP / HTTPS 代理（CONNECT 隧道，支持 Basic 认证）' },
  { value: 'socks5', label: 'SOCKS5', hint: 'SOCKS5，支持用户名密码认证，由代理侧解析目标域名' },
  { value: 'socks4a', label: 'SOCKS4a', hint: 'SOCKS4a，支持 IPv4 与域名目标，由代理侧解析域名' },
  { value: 'socks4', label: 'SOCKS4', hint: 'SOCKS4，目标域名在本机解析为 IPv4 后经代理连接' },
];

function protocolLabel(type: ProxyProtocol): string {
  return PROTOCOLS.find((item) => item.value === type)?.label ?? type.toUpperCase();
}

interface ProxyForm {
  name: string;
  type: ProxyProtocol;
  host: string;
  port: string;
  username: string;
  password: string;
}

const EMPTY_FORM: ProxyForm = {
  name: '',
  type: 'http',
  host: '',
  port: '8080',
  username: '',
  password: '',
};

interface Props {
  proxies: ProxyInfo[];
  onRefresh: () => Promise<void>;
}

export function ProxiesPage({ proxies, onRefresh }: Props) {
  const toast = useToast();
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ProxyInfo | null>(null);
  const [form, setForm] = useState<ProxyForm>(EMPTY_FORM);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [deleting, setDeleting] = useState<ProxyInfo | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const openCreate = () => {
    setEditing(null);
    setForm(EMPTY_FORM);
    setError('');
    setModalOpen(true);
  };

  const openEdit = (proxy: ProxyInfo) => {
    setEditing(proxy);
    setForm({
      name: proxy.name,
      type: proxy.type,
      host: proxy.host,
      port: String(proxy.port),
      username: proxy.username,
      password: '',
    });
    setError('');
    setModalOpen(true);
  };

  const save = async () => {
    if (busy) return;
    const name = form.name.trim();
    const host = form.host.trim();
    const port = Number(form.port);
    if (!name) return setError('请填写代理名称');
    if (!host) return setError('请填写代理服务器地址');
    if (/\s/.test(host) || /[\\/]/.test(host) || host.startsWith('-')) return setError('代理服务器地址包含无效字符');
    if (!Number.isInteger(port) || port < 1 || port > 65535) return setError('端口号需为 1 到 65535 之间的整数');
    const payload: ProxyPayload = {
      name,
      type: form.type,
      host,
      port,
      username: form.username.trim(),
      ...(form.password ? { password: form.password } : {}),
    };
    setBusy(true);
    setError('');
    try {
      if (editing) await api.updateProxy(editing.id, payload);
      else await api.createProxy(payload);
      toast({
        kind: 'success',
        title: editing ? '代理已更新' : '代理已添加',
        message: `${protocolLabel(form.type)} · ${host}:${port}`,
      });
      setModalOpen(false);
      setEditing(null);
      setForm(EMPTY_FORM);
      await onRefresh();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '保存代理失败');
    } finally {
      setBusy(false);
    }
  };

  const confirmDelete = async () => {
    if (!deleting || deleteBusy) return;
    setDeleteBusy(true);
    try {
      await api.deleteProxy(deleting.id);
      toast({ kind: 'success', title: '代理已删除', message: `已删除「${deleting.name}」；相关主机将回退到默认连接方式` });
      setDeleting(null);
      await onRefresh();
    } catch (e) {
      toast({ kind: 'error', title: '删除代理失败', message: e instanceof ApiError ? e.message : '请稍后重试' });
    } finally {
      setDeleteBusy(false);
    }
  };

  const refresh = async () => {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  const activeProtocol = PROTOCOLS.find((item) => item.value === form.type);

  return (
    <div className="page-stack">
      <div className="card proxy-intro">
        <span className="proxy-intro-icon"><Globe size={18} /></span>
        <div>
          <strong>
            代理设置
            <HelpTip label="代理设置说明">
              在这里集中保存多个代理服务器，可在主机的默认连接方式或单个 IP 的单独连接方式中选择使用。
              <br />
              支持 HTTP CONNECT（含 Basic 认证）、SOCKS5（含用户名密码认证）、SOCKS4 与 SOCKS4a。
              <br />
              代理密码使用保险库密钥加密保存，不会在列表、接口响应或日志中返回；只有连接与探测在内部使用。
            </HelpTip>
          </strong>
          <p>保存多个代理服务器，供主机与单个 IP 选择连接方式</p>
        </div>
        <div className="proxy-intro-actions">
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void refresh()} disabled={refreshing}>
            {refreshing ? <Spinner size={14} /> : <RefreshCw size={14} />} 刷新
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={openCreate}>
            <Plus size={14} /> 新增代理
          </button>
        </div>
      </div>

      {proxies.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<Globe size={26} />}
            title="还没有配置代理"
            description="添加一个 HTTP CONNECT 或 SOCKS 代理后，即可在主机连接方式中选择使用。"
            action={<button type="button" className="btn btn-primary" onClick={openCreate}><Plus size={15} /> 新增第一个代理</button>}
          />
        </div>
      ) : (
        <div className="proxy-grid">
          {proxies.map((proxy) => (
            <article key={proxy.id} className="card proxy-card">
              <div className="proxy-card-head">
                <div className="proxy-card-title">
                  <span className="proxy-card-icon"><Globe size={15} /></span>
                  <div>
                    <strong>{proxy.name}</strong>
                    <span className={cx('proxy-protocol-badge', `proxy-protocol-${proxy.type}`)}>{protocolLabel(proxy.type)}</span>
                  </div>
                </div>
                <div className="proxy-card-actions">
                  <button type="button" className="icon-btn" title="编辑" aria-label={`编辑 ${proxy.name}`} onClick={() => openEdit(proxy)}>
                    <Pencil size={14} />
                  </button>
                  <button type="button" className="icon-btn icon-btn-danger" title="删除" aria-label={`删除 ${proxy.name}`} onClick={() => setDeleting(proxy)}>
                    <Trash2 size={14} />
                  </button>
                </div>
              </div>
              <div className="proxy-card-addr mono">
                <Network size={13} /> {proxy.host}:{proxy.port}
              </div>
              <div className="proxy-card-meta">
                <span>{proxy.username ? `认证用户：${proxy.username}` : '无需认证'}</span>
                {proxy.has_password && <span className="proxy-secret-tag">已保存密码</span>}
              </div>
              <div className="proxy-card-foot">更新于 {formatDateTime(proxy.updated_at)}</div>
            </article>
          ))}
        </div>
      )}

      <Modal
        open={modalOpen}
        title={editing ? '编辑代理' : '新增代理'}
        subtitle={editing ? '留空密码表示保持原有密码不变。' : '保存后可在主机或单个 IP 的连接方式中选择该代理。'}
        icon={<Globe size={19} />}
        onClose={() => { if (!busy) setModalOpen(false); }}
        dismissible={!busy}
        width={540}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setModalOpen(false)} disabled={busy}>取消</button>
            <button type="button" className="btn btn-primary" onClick={() => void save()} disabled={busy}>
              {busy ? <Spinner size={14} /> : <ShieldCheck size={14} />} {editing ? '保存修改' : '保存代理'}
            </button>
          </>
        }
      >
        <div className="form-sections">
          <div className="grid-2">
            <Field label="代理名称">
              <input
                className="input"
                value={form.name}
                onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
                maxLength={80}
                placeholder="例如：公司 HTTP 代理"
                disabled={busy}
                autoFocus
              />
            </Field>
            <Field label="代理协议" hint={activeProtocol?.hint}>
              <select
                className="select"
                value={form.type}
                onChange={(e) => {
                  const next = e.target.value as ProxyProtocol;
                  setForm((f) => ({
                    ...f,
                    type: next,
                    port: f.port === '8080' || f.port === '1080' || f.port === '1081' ? (next === 'http' ? '8080' : next === 'socks5' ? '1080' : '1081') : f.port,
                  }));
                }}
                disabled={busy}
                aria-label="代理协议"
              >
                {PROTOCOLS.map((item) => (
                  <option key={item.value} value={item.value}>{item.label}</option>
                ))}
              </select>
            </Field>
          </div>
          <div className="grid-host">
            <Field label="代理服务器地址">
              <input
                className="input mono"
                value={form.host}
                onChange={(e) => setForm((f) => ({ ...f, host: e.target.value }))}
                maxLength={253}
                placeholder="127.0.0.1 或 proxy.example.com"
                spellCheck={false}
                autoComplete="off"
                disabled={busy}
              />
            </Field>
            <Field label="端口">
              <input
                className="input mono"
                value={form.port}
                onChange={(e) => setForm((f) => ({ ...f, port: e.target.value.replace(/[^\d]/g, '') }))}
                inputMode="numeric"
                maxLength={5}
                placeholder={form.type === 'http' ? '8080' : '1080'}
                disabled={busy}
              />
            </Field>
          </div>
          <div className="grid-2">
            <Field label="认证用户名" optional>
              <input
                className="input mono"
                value={form.username}
                onChange={(e) => setForm((f) => ({ ...f, username: e.target.value }))}
                maxLength={200}
                placeholder="无需认证可留空"
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
            </Field>
            <Field label={editing && editing.has_password ? '认证密码（留空保持不变）' : '认证密码'} optional>
              <PasswordInput
                value={form.password}
                onChange={(v) => setForm((f) => ({ ...f, password: v }))}
                placeholder={editing && editing.has_password ? '留空保持现有密码' : '无需认证可留空'}
                autoComplete="new-password"
                disabled={busy}
                ariaLabel="代理认证密码"
              />
            </Field>
          </div>
          {error && <Alert kind="error">{error}</Alert>}
        </div>
      </Modal>

      <ConfirmDialog
        open={deleting !== null}
        title="删除代理"
        message={deleting ? `确定删除代理「${deleting.name}」吗？使用该代理的主机或 IP 将回退到默认连接方式。` : ''}
        confirmLabel="删除"
        danger
        busy={deleteBusy}
        onConfirm={() => void confirmDelete()}
        onClose={() => { if (!deleteBusy) setDeleting(null); }}
      />
    </div>
  );
}
