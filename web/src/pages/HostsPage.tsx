import { useEffect, useLayoutEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowRightLeft,
  ArrowUpDown,
  Boxes,
  Cable,
  Check,
  CircleAlert,
  CircleDashed,
  Eye,
  FolderOpen,
  FolderPlus,
  History,
  KeyRound,
  Layers,
  Lock,
  Network,
  Pencil,
  Plus,
  Route,
  Search,
  Server,
  ShieldCheck,
  StickyNote,
  Terminal,
  Trash2,
  TriangleAlert,
  Upload,
  UserPlus,
  Wand2,
  Waypoints,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import { api, ApiError, type HostPayload } from '../api';
import type { HostGroup, HostInfo, HostKind, KeyInfo, ProxyInfo, SecurityPolicies, SecurityPolicyMode, SecurityPolicyOverrides } from '../types';
import {
  AlgoTile,
  Alert,
  ConfirmDialog,
  CopyButton,
  EmptyState,
  Field,
  HelpTip,
  IconButton,
  Modal,
  PasswordInput,
  Segmented,
  Spinner,
  Toggle,
  cx,
  useToast,
} from '../components/ui';
import { HostAddressModal, aliveHostAddresses } from '../components/HostAddressModal';
import {
  DEFAULT_SECURITY_POLICY,
  EMPTY_SECURITY_OVERRIDES,
  SecurityPolicyEffectiveText,
  SecurityPolicyOverrideFields,
  effectiveSecurityPolicy,
} from '../components/SecurityPolicyEditor';
import { usePersistedState } from '../lib/usePersistedState';
import { generateStrongPassword } from '../lib/password';
import { formatDate, relativeTime, shortFingerprint } from '../lib/format';

interface Props {
  hosts: HostInfo[];
  groups: HostGroup[];
  proxies: ProxyInfo[];
  keys: KeyInfo[];
  now: number;
  onRefresh: () => Promise<void>;
  onOpenKey: (id: number) => void;
  onOpenImport: (groupId?: number | null) => void;
  onGoKeys: () => void;
  onDeployKey: (host: HostInfo) => void;
  kindScope?: 'kubernetes';
  onGoForwards?: () => void;
  onPortForward?: (host: HostInfo) => void;
  onConnectInTerminal: (host: HostInfo, address?: string) => void;
}

function hostConn(host: Pick<HostInfo, 'username' | 'hostname' | 'port'>): string {
  return `${host.username}@${host.hostname}${host.port !== 22 ? `:${host.port}` : ''}`;
}

function hostUsesJump(host: HostInfo, jumpHostId: number): boolean {
  if (host.jump_host_id === jumpHostId) return true;
  return Object.values(host.address_jumps ?? {}).some((value) => value === jumpHostId);
}

// ---------------------------------------------------------------------------
// Create / edit host
// ---------------------------------------------------------------------------

interface HostModalProps {
  open: boolean;
  host: HostInfo | null;
  keys: KeyInfo[];
  groups: HostGroup[];
  proxies: ProxyInfo[];
  allHosts: HostInfo[];
  defaultGroupId: number | null;
  defaultKind?: HostKind;
  onClose: () => void;
  onSaved: () => Promise<void>;
  onGoKeys: () => void;
}

function HostModal({ open, host, keys, groups, proxies, allHosts, defaultGroupId, defaultKind = 'standard', onClose, onSaved, onGoKeys }: HostModalProps) {
  const toast = useToast();
  const activeKeys = keys.filter((k) => k.status === 'active');
  const [name, setName] = useState('');
  const [hostname, setHostname] = useState('');
  const [extraIps, setExtraIps] = useState<string[]>([]);
  const [extraPorts, setExtraPorts] = useState<string[]>([]);
  const [extraMethods, setExtraMethods] = useState<string[]>([]);
  const [port, setPort] = useState('22');
  const [username, setUsername] = useState('');
  const [authType, setAuthType] = useState<'key' | 'password'>('key');
  const [keyId, setKeyId] = useState('');
  const [password, setPassword] = useState('');
  const [sudoPassword, setSudoPassword] = useState('');
  const [clearSudoPassword, setClearSudoPassword] = useState(false);
  const [notes, setNotes] = useState('');
  const [groupId, setGroupId] = useState('');
  const [isJump, setIsJump] = useState(false);
  const [ignoreKnownHosts, setIgnoreKnownHosts] = useState(false);
  const [jumpHostId, setJumpHostId] = useState('');
  const [proxyId, setProxyId] = useState('');
  const [kind, setKind] = useState<HostKind>('standard');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [policyOverrides, setPolicyOverrides] = useState<SecurityPolicyOverrides>(EMPTY_SECURITY_OVERRIDES);
  const [initialPolicyOverrides, setInitialPolicyOverrides] = useState<SecurityPolicyOverrides>(EMPTY_SECURITY_OVERRIDES);
  const [policySsh, setPolicySsh] = useState<SecurityPolicyMode | null>(null);
  const [initialPolicySsh, setInitialPolicySsh] = useState<SecurityPolicyMode | null>(null);
  const [policyState, setPolicyState] = useState<SecurityPolicies | null>(null);
  const [policyLoading, setPolicyLoading] = useState(false);
  const [policyError, setPolicyError] = useState('');

  useLayoutEffect(() => {
    if (!open) return;
    setName(host?.name ?? '');
    setHostname(host?.hostname ?? '');
    const loadedExtraIps = host?.extra_ips ?? [];
    setExtraIps(loadedExtraIps);
    const loadedProxyJumps = host?.address_proxies ?? {};
    const loadedAddrJumps = host?.address_jumps ?? {};
    setExtraMethods(
      loadedExtraIps.map((ip) => {
        const key = ip.trim().toLowerCase();
        if (key in loadedProxyJumps) return `proxy:${loadedProxyJumps[key]}`;
        if (!(key in loadedAddrJumps)) return '';
        const value = loadedAddrJumps[key];
        return value == null ? 'direct' : `jump:${value}`;
      }),
    );
    setExtraPorts(
      loadedExtraIps.map((ip) => {
        const key = ip.trim().toLowerCase();
        const value = host?.address_ports?.[key];
        return value != null ? String(value) : '';
      }),
    );
    setPort(String(host?.port ?? 22));
    setUsername(host?.username ?? '');
    setAuthType(host?.auth_type ?? 'key');
    const currentKeyActive = host?.key_id != null && activeKeys.some((k) => k.id === host.key_id);
    setKeyId(host ? (currentKeyActive ? String(host.key_id) : '') : activeKeys[0] ? String(activeKeys[0].id) : '');
    setPassword('');
    setSudoPassword('');
    setClearSudoPassword(false);
    setNotes(host?.notes ?? '');
    const presetGroup = host ? host.group_id : defaultGroupId;
    setGroupId(presetGroup != null && groups.some((g) => g.id === presetGroup) ? String(presetGroup) : '');
    setIsJump(Boolean(host?.is_jump));
    setIgnoreKnownHosts(Boolean(host?.ignore_known_hosts));
    setJumpHostId(host?.jump_host_id != null ? String(host.jump_host_id) : '');
    setProxyId(host?.proxy_id != null ? String(host.proxy_id) : '');
    setKind(host ? host.kind ?? 'standard' : defaultKind);
    setError('');
    setBusy(false);
    setPolicyOverrides(EMPTY_SECURITY_OVERRIDES);
    setInitialPolicyOverrides(EMPTY_SECURITY_OVERRIDES);
    setPolicySsh(null);
    setInitialPolicySsh(null);
    setPolicyState(null);
    setPolicyError('');
    setPolicyLoading(Boolean(host));
    if (host) {
      let cancelled = false;
      void api
        .getSecurityPolicies()
        .then((res) => {
          if (cancelled) return;
          setPolicyState(res);
          const device = res.devices.find((d) => d.id === host.id);
          const overrides = device?.overrides ?? EMPTY_SECURITY_OVERRIDES;
          setPolicyOverrides(overrides);
          setInitialPolicyOverrides(overrides);
          setPolicySsh(device?.ssh_override ?? null);
          setInitialPolicySsh(device?.ssh_override ?? null);
        })
        .catch((e) => {
          if (!cancelled) setPolicyError(e instanceof ApiError ? e.message : '无法读取授权策略');
        })
        .finally(() => {
          if (!cancelled) setPolicyLoading(false);
        });
      return () => {
        cancelled = true;
      };
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, host, defaultGroupId]);

  const editing = Boolean(host);
  const currentKeyInactive = Boolean(host && host.key && !host.key.active);
  const defaultGroup = defaultGroupId != null ? groups.find((g) => g.id === defaultGroupId) : null;
  const jumpCandidates = allHosts.filter((h) => h.is_jump && h.id !== host?.id);
  const roleLocked = Boolean(host && host.jump_dependent_count > 0);
  const jumpPreview = (() => {
    if (!jumpHostId) return null;
    const byId = new Map(allHosts.map((h) => [h.id, h]));
    const names: string[] = [];
    const seen = new Set<number>();
    if (host) seen.add(host.id);
    let cursor: number | null = Number(jumpHostId);
    let broken: string | null = null;
    while (cursor != null) {
      if (seen.has(cursor)) {
        broken = '会形成循环跳板关系';
        break;
      }
      seen.add(cursor);
      const node = byId.get(cursor);
      if (!node) {
        broken = '跳板主机不存在';
        break;
      }
      names.push(node.name);
      if (!node.is_jump) {
        broken = `主机「${node.name}」未设为跳板机`;
        break;
      }
      if (names.length > 8) {
        broken = '跳板层级超过 8 级';
        break;
      }
      cursor = node.jump_host_id;
    }
    return { names, broken };
  })();
  const jumpHint = jumpPreview
    ? jumpPreview.broken
      ? `跳板链异常：${jumpPreview.broken}`
      : `跳板链：${jumpPreview.names.join(' → ')} → 目标主机（${jumpPreview.names.length} 级）`
    : jumpCandidates.length === 0
      ? '还没有设为跳板机角色的主机 — 在任意主机的编辑中开启「设为跳板机」后即可选择'
      : '选择一台已设为跳板机角色的主机；可多级串联，最多 8 级';
  const selectedGroupPolicy = groupId && policyState ? policyState.groups.find((g) => String(g.id) === groupId)?.overrides : null;
  const effectivePolicy = effectiveSecurityPolicy(
    policyState?.global ?? DEFAULT_SECURITY_POLICY,
    selectedGroupPolicy,
    policyOverrides,
  );
  const selectedGroup = groupId && policyState ? policyState.groups.find((g) => String(g.id) === groupId) ?? null : null;
  const effectiveSshPolicy: SecurityPolicyMode =
    policySsh ?? selectedGroup?.ssh_effective ?? policyState?.ssh_global ?? 'approve';
  const policyDirty =
    initialPolicyOverrides.none !== policyOverrides.none ||
    initialPolicyOverrides.low !== policyOverrides.low ||
    initialPolicyOverrides.high !== policyOverrides.high ||
    initialPolicySsh !== policySsh;

  const submit = async () => {
    if (busy) return;
    setError('');
    const trimmedName = name.trim();
    const trimmedHost = hostname.trim();
    const trimmedUser = username.trim();
    const portNum = Number(port);
    if (!trimmedName) return setError('请填写主机名称');
    if (!trimmedHost) return setError('请填写主机地址（IP 或域名）');
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return setError('端口号需为 1 到 65535 之间的整数');
    if (!trimmedUser) return setError('请填写登录用户名');
    if (/\s/.test(trimmedUser) || /[@/:]/.test(trimmedUser)) return setError('用户名不能包含空格或 @ / : 等字符');
    if (/\s/.test(trimmedHost) || /[\\/]/.test(trimmedHost)) return setError('主机地址包含无效字符');
    const cleanedExtraIps = extraIps.map((item) => item.trim()).filter(Boolean);
    if (cleanedExtraIps.length > 16) return setError('其他 IP 最多添加 16 个');
    const addressSeen = new Set([trimmedHost.toLowerCase()]);
    for (const ip of cleanedExtraIps) {
      if (ip.length > 253 || /\s/.test(ip) || /[\\/]/.test(ip) || ip.startsWith('-')) return setError('其他 IP 地址包含无效字符');
      const key = ip.toLowerCase();
      if (addressSeen.has(key)) return setError('其他 IP 不能与主机地址或其他 IP 重复');
      addressSeen.add(key);
    }
    const addressPorts: Record<string, number> = {};
    for (let i = 0; i < cleanedExtraIps.length; i += 1) {
      const rawPort = (extraPorts[i] ?? '').trim();
      if (!rawPort) continue;
      const portNumForIp = Number(rawPort);
      if (!/^\d+$/.test(rawPort) || !Number.isInteger(portNumForIp) || portNumForIp < 1 || portNumForIp > 65535) {
        return setError(`其他 IP「${cleanedExtraIps[i]}」的端口需为 1 到 65535 之间的整数`);
      }
      addressPorts[cleanedExtraIps[i].toLowerCase()] = portNumForIp;
    }
    if (authType === 'key') {
      if (!keyId) return setError(activeKeys.length === 0 ? '没有可用的活跃密钥，请先创建密钥' : '请选择一把用于认证的密钥');
    } else {
      const keepExisting = editing && host?.has_password && !password;
      if (!password && !keepExisting) return setError('请填写登录密码');
    }

    const addressJumps: Record<string, number | null> = {};
    const addressProxies: Record<string, number> = {};
    cleanedExtraIps.forEach((ip, index) => {
      const selection = extraMethods[index] ?? '';
      if (!selection) return;
      const key = ip.toLowerCase();
      if (selection === 'direct') addressJumps[key] = null;
      else if (selection.startsWith('jump:')) addressJumps[key] = Number(selection.slice(5));
      else if (selection.startsWith('proxy:')) addressProxies[key] = Number(selection.slice(6));
    });

    const payload: HostPayload = {
      name: trimmedName,
      hostname: trimmedHost,
      extra_ips: cleanedExtraIps,
      address_jumps: addressJumps,
      address_proxies: addressProxies,
      address_ports: addressPorts,
      port: portNum,
      username: trimmedUser,
      auth_type: authType,
      notes: notes.trim(),
      group_id: groupId ? Number(groupId) : null,
      is_jump: isJump,
      ignore_known_hosts: ignoreKnownHosts,
      jump_host_id: !proxyId && jumpHostId ? Number(jumpHostId) : null,
      proxy_id: proxyId ? Number(proxyId) : null,
      kind,
    };
    if (authType === 'key') payload.key_id = Number(keyId);
    else if (password) payload.password = password;
    if (sudoPassword) payload.sudo_password = sudoPassword;
    else if (editing && clearSudoPassword) payload.sudo_password = null;

    setBusy(true);
    try {
      if (editing && host) {
        await api.updateHost(host.id, payload);
        if (policyDirty) await api.saveHostSecurityPolicy(host.id, { ...policyOverrides, ssh_mode: policySsh });
      } else {
        await api.createHost(payload);
      }
      toast({ kind: 'success', title: editing ? '主机已更新' : '主机已添加', message: `${trimmedUser}@${trimmedHost}:${portNum}` });
      await onSaved();
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '保存主机失败');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      title={editing ? '编辑远程主机' : '添加远程主机'}
      subtitle={
        editing
          ? host?.name
          : defaultGroup
            ? `新主机会加入分组「${defaultGroup.name}」，也可以在下方的「所属分组」中更改。`
            : '登记一台需要通过 SSH 访问的服务器，并关联认证凭据。'
      }
      icon={<Server size={20} />}
      onClose={onClose}
      width={680}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
            取消
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={busy}>
            {busy ? <Spinner size={15} /> : editing ? <Pencil size={15} /> : <Plus size={15} />}
            {busy ? '正在保存…' : editing ? '保存修改' : '添加主机'}
          </button>
        </>
      }
    >
      <div className="form-sections">
        <div className="grid-2">
          <Field label="主机名称">
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="例如：生产环境 Web-01" maxLength={80} autoFocus />
          </Field>
          <Field label="所属分组" optional hint={groups.length === 0 ? '还没有分组，可在主机页顶部点击「新建分组」创建' : undefined}>
            <select className="select" value={groupId} onChange={(e) => setGroupId(e.target.value)}>
              <option value="">未分组</option>
              {groups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <Field
          label="主机类型"
          hint={
            kind === 'kubernetes'
              ? '标记为 Kubernetes（K8s）主机，便于在「Kubernetes」页面集中管理，并为节点或集群服务配置 SSH 端口映射。'
              : '普通远程主机；所有主机都可绑定跳板机、使用内建终端与端口映射。'
          }
        >
          <Segmented<HostKind>
            options={[
              { value: 'standard', label: '普通主机' },
              { value: 'kubernetes', label: 'Kubernetes（K8s）' },
            ]}
            value={kind}
            onChange={setKind}
            ariaLabel="主机类型"
          />
        </Field>
        <Field
          label="地址与连接方式"
          hint="同一设备可添加多个 IP 或域名，并为每个地址单独设置端口、跳板机或代理；留空端口时沿用主地址端口，连接方式选择「跟随默认」时沿用主地址的默认连接方式。探测时会检测全部地址，仅一个存活时自动使用它连接，多个存活时连接前由你选择。"
        >
          <div className="host-address-editor">
            <div className="host-address-head" aria-hidden>
              <span>地址</span>
              <span>端口</span>
              <span>连接方式</span>
              <span />
            </div>
            <div className="host-address-row">
              <div className="host-address-primary-field">
                <span className="host-address-primary-tag">主地址</span>
                <input
                  className="input mono"
                  value={hostname}
                  onChange={(e) => setHostname(e.target.value)}
                  placeholder="192.168.1.10 或 server.example.com"
                  maxLength={253}
                  spellCheck={false}
                  autoComplete="off"
                  aria-label="主机地址"
                />
              </div>
              <input
                className="input mono host-port-input"
                value={port}
                onChange={(e) => setPort(e.target.value.replace(/[^\d]/g, ''))}
                placeholder="22"
                inputMode="numeric"
                maxLength={5}
                aria-label="主地址端口"
                title="主地址端口；其他地址留空端口时沿用此端口"
              />
              <select
                className="select host-method-select"
                value={proxyId ? `proxy:${proxyId}` : jumpHostId ? `jump:${jumpHostId}` : ''}
                onChange={(e) => {
                  const value = e.target.value;
                  if (value.startsWith('proxy:')) {
                    setProxyId(value.slice(6));
                    setJumpHostId('');
                  } else if (value.startsWith('jump:')) {
                    setJumpHostId(value.slice(5));
                    setProxyId('');
                  } else {
                    setJumpHostId('');
                    setProxyId('');
                  }
                }}
                aria-label="主地址默认连接方式"
                title={proxyId ? '默认连接经所选代理；单个 IP 可在下方单独改为跳板机、代理或直连' : jumpHint}
              >
                <option value="">直连（不使用跳板机 / 代理）</option>
                {jumpCandidates.length > 0 && (
                  <optgroup label="跳板机">
                    {jumpCandidates.map((h) => (
                      <option key={h.id} value={`jump:${h.id}`}>
                        跳板 · {h.name}
                      </option>
                    ))}
                  </optgroup>
                )}
                {proxies.length > 0 && (
                  <optgroup label="代理">
                    {proxies.map((px) => (
                      <option key={px.id} value={`proxy:${px.id}`}>
                        代理 · {px.name}
                      </option>
                    ))}
                  </optgroup>
                )}
              </select>
              <span className="host-address-row-spacer" />
            </div>
            {extraIps.map((ip, index) => (
              <div className="host-address-row" key={index}>
                <input
                  className="input mono"
                  value={ip}
                  onChange={(e) => setExtraIps((prev) => prev.map((item, i) => (i === index ? e.target.value : item)))}
                  placeholder="其他 IP 或 backup.example.com"
                  maxLength={253}
                  spellCheck={false}
                  autoComplete="off"
                  aria-label={`其他 IP ${index + 1}`}
                />
                <input
                  className="input mono host-port-input"
                  value={extraPorts[index] ?? ''}
                  onChange={(e) =>
                    setExtraPorts((prev) => {
                      const next = [...prev];
                      while (next.length <= index) next.push('');
                      next[index] = e.target.value.replace(/[^\d]/g, '');
                      return next;
                    })
                  }
                  placeholder={port || '22'}
                  inputMode="numeric"
                  maxLength={5}
                  aria-label={`其他 IP ${index + 1} 端口`}
                  title="该 IP 单独使用的端口；留空沿用主地址端口"
                />
                <select
                  className="select host-method-select"
                  value={extraMethods[index] ?? ''}
                  onChange={(e) =>
                    setExtraMethods((prev) => {
                      const next = [...prev];
                      while (next.length <= index) next.push('');
                      next[index] = e.target.value;
                      return next;
                    })
                  }
                  aria-label={`其他 IP ${index + 1} 的连接方式`}
                  title="该 IP 单独使用的连接方式；选择「跟随默认」时沿用主地址默认连接方式"
                >
                  <option value="">跟随默认连接</option>
                  <option value="direct">直连（不使用跳板机/代理）</option>
                  {jumpCandidates.length > 0 && (
                    <optgroup label="跳板机">
                      {jumpCandidates.map((h) => (
                        <option key={h.id} value={`jump:${h.id}`}>
                          跳板 · {h.name}
                        </option>
                      ))}
                    </optgroup>
                  )}
                  {proxies.length > 0 && (
                    <optgroup label="代理">
                      {proxies.map((px) => (
                        <option key={px.id} value={`proxy:${px.id}`}>
                          代理 · {px.name}（{px.type} {px.host}:{px.port}）
                        </option>
                      ))}
                    </optgroup>
                  )}
                </select>
                <button
                  type="button"
                  className="icon-btn"
                  title="移除 IP"
                  aria-label="移除 IP"
                  onClick={() => {
                    setExtraIps((prev) => prev.filter((_, i) => i !== index));
                    setExtraPorts((prev) => prev.filter((_, i) => i !== index));
                    setExtraMethods((prev) => prev.filter((_, i) => i !== index));
                  }}
                >
                  <X size={14} />
                </button>
              </div>
            ))}
            <button
              type="button"
              className="btn btn-secondary btn-sm extra-ip-add"
              onClick={() => {
                setExtraIps((prev) => (prev.length >= 16 ? prev : [...prev, '']));
                setExtraPorts((prev) => (prev.length >= 16 ? prev : [...prev, '']));
                setExtraMethods((prev) => (prev.length >= 16 ? prev : [...prev, '']));
              }}
              disabled={extraIps.length >= 16}
            >
              <Plus size={14} /> 添加 IP
            </button>
          </div>
        </Field>
        <Field label="登录用户名">
          <input className="input mono" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="例如：deploy" maxLength={64} spellCheck={false} autoComplete="off" />
        </Field>
        <div className={cx('jump-role-box', isJump && 'jump-role-box-on')}>
          <Toggle
            checked={isJump}
            onChange={(v) => {
              setIsJump(v);
              if (error) setError('');
            }}
            disabled={roleLocked}
            label="将这台主机设为跳板机"
            description={
              roleLocked
                ? `已有 ${host?.jump_dependent_count} 台主机经这台主机跳转；请先调整这些主机的默认跳板或单独 IP 跳板设置，才能取消它的跳板机角色。`
                : '设为跳板机后，其他主机可在默认跳板或单个 IP 的跳板设置中选择它；跳板机自身也可以再经另一台跳板机连接，形成多级跳板。'
            }
          />
        </div>
        <div className={cx('jump-role-box', ignoreKnownHosts && 'jump-role-box-on')}>
          <Toggle
            checked={ignoreKnownHosts}
            onChange={(v) => setIgnoreKnownHosts(v)}
            label="忽略主机密钥校验"
            description="开启后连接该主机不校验主机密钥（内置 SSH 直接跳过校验；系统 ssh 接管配置写入 StrictHostKeyChecking no）。关闭时使用 Keybox 内置 known_hosts 数据库校验，不读写 ~/.ssh/known_hosts。"
          />
        </div>
        {jumpPreview?.broken && (
          <Alert kind="warning">跳板链预览异常：{jumpPreview.broken}。保存时将被拒绝，请改选其他跳板机。</Alert>
        )}

        <div className="form-section">
          <div className="form-section-title">认证方式</div>
          <Segmented
            ariaLabel="认证方式"
            value={authType}
            onChange={setAuthType}
            options={[
              { value: 'key', label: '密钥认证（推荐）' },
              { value: 'password', label: '密码认证' },
            ]}
          />
          {authType === 'key' && (
            <div className="stack-8">
              {activeKeys.length === 0 ? (
                <Alert
                  kind="warning"
                  action={
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => { onClose(); onGoKeys(); }}>
                      去创建密钥
                    </button>
                  }
                >
                  保险库中还没有活跃密钥，无法使用密钥认证。
                </Alert>
              ) : (
                <Field
                  label="使用的密钥"
                  hint={
                    <span>
                      公钥应已写入目标服务器的 <code>~/.ssh/authorized_keys</code>
                    </span>
                  }
                >
                  <select className="select" value={keyId} onChange={(e) => setKeyId(e.target.value)}>
                    {!keyId && <option value="">请选择活跃密钥…</option>}
                    {activeKeys.map((k) => (
                      <option key={k.id} value={k.id}>
                        {k.name} · {k.type_label} · {shortFingerprint(k.fingerprint)}
                      </option>
                    ))}
                  </select>
                </Field>
              )}
              {currentKeyInactive && (
                <Alert kind="warning">当前绑定的密钥「{host?.key?.name}」已不再活跃，请为这台主机重新选择一把活跃密钥。</Alert>
              )}
            </div>
          )}
          {authType === 'password' && (
            <Field
              label={editing && host?.has_password ? '登录密码（留空保持不变）' : '登录密码'}
              hint="密码将使用主密码加密保存在保险库中，列表与日志不会显示明文。"
            >
              <div className="inline-fields">
                <PasswordInput
                  value={password}
                  onChange={setPassword}
                  placeholder={editing && host?.has_password ? '留空则保持现有密码' : '输入服务器登录密码'}
                  autoComplete="new-password"
                />
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => setPassword(generateStrongPassword())} title="生成 24 位强口令">
                  <Wand2 size={14} /> 随机生成
                </button>
              </div>
            </Field>
          )}
          <Field
            label={editing && host?.has_sudo_password ? 'sudo 密码（留空保持不变）' : 'sudo 密码'}
            optional
            hint="供 MCP ssh_exec(sudo=true) 非交互执行 sudo 命令使用，单独加密保存且永不返回给 Agent；密码认证主机留空时默认复用已保存的登录密码，NOPASSWD 主机可不填。"
          >
            <PasswordInput
              value={sudoPassword}
              onChange={(v) => {
                setSudoPassword(v);
                if (v) setClearSudoPassword(false);
              }}
              placeholder={editing && host?.has_sudo_password ? '已保存 sudo 密码（留空保持不变）' : '输入 sudo 密码（可选）'}
              autoComplete="new-password"
            />
          </Field>
          {editing && host?.has_sudo_password && !sudoPassword && (
            <label className="toggle-row">
              <input
                type="checkbox"
                className="check-input"
                checked={clearSudoPassword}
                onChange={(e) => setClearSudoPassword(e.target.checked)}
              />
              <span className="toggle-label">清除已保存的 sudo 密码</span>
            </label>
          )}
        </div>

        {editing && host && (
          <div className="form-section">
            <div className="form-section-title">
              <ShieldCheck size={14} /> 授权策略（设备覆盖）
              <HelpTip label="设备授权策略">
                设备策略覆盖所属分组策略，分组策略覆盖全局策略；选择「继承」的等级沿用上级策略。
                <br />
                允许：直接自动放行；禁止：直接拒绝；审批：进入现有审批流程。密码箱获取使用条目独立授权策略（默认禁止）。无风险、低风险、高风险全部设为「禁止」的主机不会出现在 MCP list_hosts 查询结果中，但仍在主机管理界面显示。
                <br />
                SSH 接管策略控制系统 ssh 命令接管：允许 = 直接使用保险库凭据不弹窗；禁止 = 拒绝签名与密码获取；审批 = 每个终端会话首次使用时弹窗确认，之后本终端会话自动放行。
              </HelpTip>
            </div>
            {policyError && <Alert kind="error">{policyError}</Alert>}
            {policyLoading ? (
              <div className="inline-hint"><Spinner size={13} /> 正在读取授权策略…</div>
            ) : (
              <>
                <SecurityPolicyOverrideFields
                  overrides={policyOverrides}
                  effective={effectivePolicy}
                  disabled={busy}
                  onChange={setPolicyOverrides}
                  sshOverride={policySsh}
                  sshEffective={effectiveSshPolicy}
                  onSshChange={setPolicySsh}
                />
                <SecurityPolicyEffectiveText effective={effectivePolicy} sshEffective={effectiveSshPolicy} />
              </>
            )}
          </div>
        )}

        <Field label="备注" optional>
          <textarea className="textarea" value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="例如：用途、所属环境、跳板机等" rows={2} maxLength={2000} />
        </Field>

        {error && <Alert kind="error">{error}</Alert>}
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Group create / rename
// ---------------------------------------------------------------------------

interface GroupNameModalProps {
  state: { mode: 'create' | 'rename'; group: HostGroup | null } | null;
  onClose: () => void;
  onRefresh: () => Promise<void>;
  onCreated: (group: HostGroup) => void;
}

function GroupNameModal({ state, onClose, onRefresh, onCreated }: GroupNameModalProps) {
  const toast = useToast();
  const open = state !== null;
  const editing = state?.mode === 'rename';
  const group = state?.group ?? null;
  const [name, setName] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setName(editing && group ? group.name : '');
    setError('');
    setBusy(false);
  }, [open, editing, group]);

  const submit = async () => {
    if (busy) return;
    setError('');
    const trimmed = name.trim();
    if (!trimmed) return setError('请输入分组名称');
    if (trimmed.length > 40) return setError('分组名称最多 40 个字符');
    setBusy(true);
    try {
      if (editing && group) {
        const res = await api.renameHostGroup(group.id, trimmed);
        await onRefresh();
        toast({ kind: 'success', title: '分组已重命名', message: `「${group.name}」→「${res.group.name}」` });
      } else {
        const res = await api.createHostGroup(trimmed);
        await onRefresh();
        toast({ kind: 'success', title: '分组已创建', message: `「${res.group.name}」` });
        onCreated(res.group);
      }
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '操作失败，请稍后重试');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      title={editing ? '重命名主机分组' : '新建主机分组'}
      subtitle={editing ? `将分组「${group?.name ?? ''}」改为新的名称，组内主机不受影响。` : '按环境、项目或团队给远程主机分组，便于筛选和批量调整。'}
      icon={editing ? <Pencil size={20} /> : <FolderPlus size={20} />}
      onClose={onClose}
      width={450}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
            取消
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={busy || !name.trim()}>
            {busy ? <Spinner size={15} /> : editing ? <Pencil size={15} /> : <FolderPlus size={15} />}
            {busy ? '正在保存…' : editing ? '保存名称' : '创建分组'}
          </button>
        </>
      }
    >
      <div className="form-sections">
        <Field label="分组名称" hint="1–40 个字符；分组名称不可重复（不区分大小写）。">
          <input
            className="input"
            value={name}
            onChange={(e) => {
              setName(e.target.value);
              if (error) setError('');
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') void submit();
            }}
            placeholder="例如：生产环境、预发环境、客户 A"
            maxLength={40}
            autoFocus
          />
        </Field>
        {error && <Alert kind="error">{error}</Alert>}
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Move a single host between groups
// ---------------------------------------------------------------------------

interface MoveHostModalProps {
  host: HostInfo | null;
  groups: HostGroup[];
  hosts: HostInfo[];
  onClose: () => void;
  onRefresh: () => Promise<void>;
}

function MoveHostModal({ host, groups, hosts, onClose, onRefresh }: MoveHostModalProps) {
  const toast = useToast();
  const [target, setTarget] = useState('none');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!host) return;
    setTarget(host.group_id != null ? String(host.group_id) : 'none');
    setBusy(false);
    setError('');
  }, [host]);

  const current = host ? (host.group_id != null ? String(host.group_id) : 'none') : 'none';
  const dirty = target !== current;
  const targetGroup = target === 'none' ? null : groups.find((g) => String(g.id) === target) ?? null;

  const select = (value: string) => {
    setTarget(value);
    if (error) setError('');
  };

  const submit = async () => {
    if (!host || busy || !dirty) return;
    setBusy(true);
    setError('');
    try {
      await api.updateHost(host.id, { group_id: target === 'none' ? null : Number(target) });
      await onRefresh();
      if (target === 'none') {
        toast({ kind: 'success', title: '已移出分组', message: `${host.name} 现在未分组` });
      } else if (host.group_id != null) {
        toast({ kind: 'success', title: '已移动主机', message: `${host.name}：${host.group?.name ?? '未分组'} → ${targetGroup?.name ?? ''}` });
      } else {
        toast({ kind: 'success', title: '已加入分组', message: `${host.name} → ${targetGroup?.name ?? ''}` });
      }
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '移动失败，请稍后重试');
    } finally {
      setBusy(false);
    }
  };

  const confirmLabel = host?.group_id != null ? (target === 'none' ? '移出分组' : '移动到分组') : '加入分组';

  return (
    <Modal
      open={Boolean(host)}
      title={host?.group_id ? '移动主机分组' : '将主机加入分组'}
      subtitle={host ? `${host.name} · ${hostConn(host)}` : undefined}
      icon={<ArrowRightLeft size={20} />}
      onClose={onClose}
      width={460}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
            取消
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={busy || !dirty}>
            {busy ? <Spinner size={15} /> : <ArrowRightLeft size={15} />}
            {confirmLabel}
          </button>
        </>
      }
    >
      <div className="form-sections">
        <div className="move-options" role="radiogroup" aria-label="选择目标分组">
          <button type="button" role="radio" aria-checked={target === 'none'} className={cx('move-option', target === 'none' && 'move-option-active')} onClick={() => select('none')}>
            <span className="move-option-icon">
              <Layers size={15} />
            </span>
            <span className="move-option-main">
              <span className="move-option-name">未分组</span>
              <span className="move-option-desc">不属于任何分组</span>
            </span>
            {current === 'none' && <span className="chip-soft chip-muted">当前</span>}
            {target === 'none' && <Check size={16} className="move-option-check" />}
          </button>
          {groups.map((g) => {
            const value = String(g.id);
            return (
              <button key={g.id} type="button" role="radio" aria-checked={target === value} className={cx('move-option', target === value && 'move-option-active')} onClick={() => select(value)}>
                <span className="move-option-icon">
                  <FolderOpen size={15} />
                </span>
                <span className="move-option-main">
                  <span className="move-option-name">{g.name}</span>
                  <span className="move-option-desc">{hosts.filter((h) => h.group_id === g.id).length} 台主机</span>
                </span>
                {current === value && <span className="chip-soft chip-muted">当前</span>}
                {target === value && <Check size={16} className="move-option-check" />}
              </button>
            );
          })}
        </div>
        {groups.length === 0 && <div className="inline-hint">还没有创建其他分组。可在主机页顶部点击「新建分组」后再回来移动主机。</div>}
        {host?.group_id != null && target === 'none' && (
          <div className="inline-hint inline-hint-warn">移出后该主机将变为「未分组」，认证凭据、登录密码与备注都会保留。</div>
        )}
        {error && <Alert kind="error">{error}</Alert>}
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Add existing hosts to a group (batch)
// ---------------------------------------------------------------------------

interface AddExistingModalProps {
  group: HostGroup | null;
  hosts: HostInfo[];
  onClose: () => void;
  onRefresh: () => Promise<void>;
}

function AddExistingModal({ group, hosts, onClose, onRefresh }: AddExistingModalProps) {
  const toast = useToast();
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!group) return;
    setSelected(new Set());
    setBusy(false);
    setError('');
  }, [group]);

  const candidates = useMemo(() => (group ? hosts.filter((h) => h.group_id !== group.id) : []), [hosts, group]);
  const selectedCount = candidates.filter((h) => selected.has(h.id)).length;

  const toggle = (id: number) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const submit = async () => {
    if (!group || busy) return;
    const ids = candidates.filter((h) => selected.has(h.id)).map((h) => h.id);
    if (!ids.length) return;
    setBusy(true);
    setError('');
    try {
      const res = await api.assignHostsToGroup(group.id, ids);
      await onRefresh();
      const parts: string[] = [];
      const movedFromOther = candidates.filter((h) => selected.has(h.id) && h.group_id != null).length;
      if (movedFromOther > 0) parts.push(`其中 ${movedFromOther} 台从其他分组移入`);
      if (res.skipped.length > 0) parts.push(`跳过 ${res.skipped.length} 台`);
      toast({
        kind: res.skipped.length ? 'warning' : 'success',
        title: `已将 ${res.assigned} 台主机加入「${group.name}」`,
        message: parts.join('；') || undefined,
      });
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '添加到分组失败');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={Boolean(group)}
      title={group ? `向「${group.name}」添加主机` : ''}
      subtitle="从其他分组或未分组中选择主机加入；已在其他分组的主机会被移动到当前分组。"
      icon={<UserPlus size={20} />}
      onClose={onClose}
      width={580}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
            取消
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={busy || selectedCount === 0}>
            {busy ? <Spinner size={15} /> : <UserPlus size={15} />}
            加入分组{selectedCount > 0 ? ` · ${selectedCount}` : ''}
          </button>
        </>
      }
    >
      {group && (
        <div className="form-sections">
          {candidates.length === 0 ? (
            <EmptyState
              compact
              icon={<FolderOpen size={22} />}
              title="没有可添加的主机"
              description="所有主机都已在这个分组中，或者还没有其他主机。可以直接点击分组上的「添加主机」新建一台。"
            />
          ) : (
            <>
              <div className="import-toolbar">
                <span>
                  已选 <strong>{selectedCount}</strong> / {candidates.length} 台主机
                </span>
                <div className="import-toolbar-actions">
                  <button type="button" className="link-btn" onClick={() => setSelected(new Set(candidates.map((h) => h.id)))} disabled={selectedCount === candidates.length}>
                    全选
                  </button>
                  <button type="button" className="link-btn" onClick={() => setSelected(new Set())} disabled={selectedCount === 0}>
                    清空
                  </button>
                </div>
              </div>
              <div className="import-list">
                {candidates.map((h) => {
                  const checked = selected.has(h.id);
                  return (
                    <label key={h.id} className={cx('import-row', checked && 'import-row-selected')}>
                      <input type="checkbox" className="check-input" checked={checked} onChange={() => toggle(h.id)} aria-label={`选择主机 ${h.name}`} />
                      <span className="host-source-icon">
                        <Server size={15} />
                      </span>
                      <div className="import-main">
                        <div className="import-title-row">
                          <span className="import-name">{h.name}</span>
                          {h.group ? (
                            <span className="chip-soft chip-brass">
                              <FolderOpen size={12} /> 当前：{h.group.name}
                            </span>
                          ) : (
                            <span className="chip-soft chip-muted">当前：未分组</span>
                          )}
                        </div>
                        <div className="import-conn mono">{hostConn(h)}</div>
                      </div>
                    </label>
                  );
                })}
              </div>
            </>
          )}
          {error && <Alert kind="error">{error}</Alert>}
        </div>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Bulk-set a jump host for every host in a group
// ---------------------------------------------------------------------------

interface GroupJumpModalProps {
  group: HostGroup | null;
  hosts: HostInfo[];
  onClose: () => void;
  onRefresh: () => Promise<void>;
}

function GroupJumpModal({ group, hosts, onClose, onRefresh }: GroupJumpModalProps) {
  const toast = useToast();
  const [target, setTarget] = useState('none');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!group) return;
    setTarget('none');
    setBusy(false);
    setError('');
  }, [group]);

  const members = useMemo(() => (group ? hosts.filter((h) => h.group_id === group.id) : []), [hosts, group]);
  const jumpHosts = useMemo(() => hosts.filter((h) => h.is_jump), [hosts]);
  const targetHost = target === 'none' ? null : jumpHosts.find((h) => String(h.id) === target) ?? null;

  const submit = async () => {
    if (!group || busy) return;
    setBusy(true);
    setError('');
    try {
      const res = await api.setGroupJumpHost(group.id, target === 'none' ? null : Number(target));
      await onRefresh();
      if (target === 'none') {
        toast({
          kind: 'success',
          title: `已清除分组「${group.name}」的跳板机设置`,
          message: res.assigned > 0 ? `${res.assigned} 台主机改为直连` : '分组内主机原本都是直连',
        });
      } else if (res.assigned === 0) {
        toast({ kind: 'warning', title: '没有主机被设置', message: res.skipped[0]?.message ?? '分组内没有可应用的主机' });
      } else {
        toast({
          kind: res.skipped.length > 0 ? 'warning' : 'success',
          title: `已为 ${res.assigned} 台主机设置跳板机「${targetHost?.name ?? ''}」`,
          message: res.skipped.length > 0 ? `跳过 ${res.skipped.length} 台：${res.skipped.map((s) => s.name).join('、')}` : undefined,
        });
      }
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '设置失败，请稍后重试');
    } finally {
      setBusy(false);
    }
  };

  const confirmLabel = target === 'none' ? '清除跳板机设置' : '设置跳板机';

  return (
    <Modal
      open={Boolean(group)}
      title={group ? `设置「${group.name}」的跳板机` : ''}
      subtitle="为分组内的主机统一设置「经跳板机连接」；已在其他分组的跳板机关系不受影响，跳板机自身或会形成循环的主机会被跳过。"
      icon={<Waypoints size={20} />}
      onClose={onClose}
      width={500}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
            取消
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={busy || members.length === 0}>
            {busy ? <Spinner size={15} /> : <Waypoints size={15} />}
            {confirmLabel}
          </button>
        </>
      }
    >
      {group && (
        <div className="form-sections">
          <div className="inline-hint">
            <FolderOpen size={14} />
            分组内共 {members.length} 台主机：{members.map((h) => h.name).join('、') || '（无）'}
          </div>
          <div className="move-options" role="radiogroup" aria-label="选择分组跳板机">
            <button type="button" role="radio" aria-checked={target === 'none'} className={cx('move-option', target === 'none' && 'move-option-active')} onClick={() => setTarget('none')}>
              <span className="move-option-icon">
                <Layers size={15} />
              </span>
              <span className="move-option-main">
                <span className="move-option-name">直连（不使用跳板机）</span>
                <span className="move-option-desc">清除分组内主机已有的跳板机关系</span>
              </span>
              {target === 'none' && <Check size={16} className="move-option-check" />}
            </button>
            {jumpHosts.map((h) => {
              const value = String(h.id);
              return (
                <button key={h.id} type="button" role="radio" aria-checked={target === value} className={cx('move-option', target === value && 'move-option-active')} onClick={() => setTarget(value)}>
                  <span className="move-option-icon">
                    <Waypoints size={15} />
                  </span>
                  <span className="move-option-main">
                    <span className="move-option-name">{h.name}</span>
                    <span className="move-option-desc">
                      {hostConn(h)} · 已被 {h.jump_dependent_count} 台使用
                      {h.uses_jump && h.jump_host ? ` · 自身经 ${h.jump_host.name} 跳转` : ''}
                    </span>
                  </span>
                  {target === value && <Check size={16} className="move-option-check" />}
                </button>
              );
            })}
          </div>
          {jumpHosts.length === 0 && (
            <div className="inline-hint">
              还没有设为跳板机角色的主机。请先在任意主机的编辑中开启「将这台主机设为跳板机」，再回来为分组设置。
            </div>
          )}
          {error && <Alert kind="error">{error}</Alert>}
        </div>
      )}
    </Modal>
  );
}

interface GroupPolicyModalProps {
  group: HostGroup | null;
  onClose: () => void;
  onRefresh: () => Promise<void>;
}

function GroupPolicyModal({ group, onClose, onRefresh }: GroupPolicyModalProps) {
  const toast = useToast();
  const [policyState, setPolicyState] = useState<SecurityPolicies | null>(null);
  const [overrides, setOverrides] = useState<SecurityPolicyOverrides>(EMPTY_SECURITY_OVERRIDES);
  const [initial, setInitial] = useState<SecurityPolicyOverrides>(EMPTY_SECURITY_OVERRIDES);
  const [sshMode, setSshMode] = useState<SecurityPolicyMode | null>(null);
  const [initialSsh, setInitialSsh] = useState<SecurityPolicyMode | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!group) return;
    let cancelled = false;
    setPolicyState(null);
    setOverrides(EMPTY_SECURITY_OVERRIDES);
    setInitial(EMPTY_SECURITY_OVERRIDES);
    setSshMode(null);
    setInitialSsh(null);
    setError('');
    setBusy(false);
    setLoading(true);
    void api
      .getSecurityPolicies()
      .then((res) => {
        if (cancelled) return;
        setPolicyState(res);
        const found = res.groups.find((g) => g.id === group.id);
        const next = found?.overrides ?? EMPTY_SECURITY_OVERRIDES;
        setOverrides(next);
        setInitial(next);
        const nextSsh = found?.ssh_override ?? null;
        setSshMode(nextSsh);
        setInitialSsh(nextSsh);
      })
      .catch((e) => {
        if (!cancelled) setError(e instanceof ApiError ? e.message : '无法读取分组授权策略');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [group]);

  const dirty =
    initial.none !== overrides.none || initial.low !== overrides.low || initial.high !== overrides.high ||
    initialSsh !== sshMode;
  const effective = effectiveSecurityPolicy(policyState?.global ?? DEFAULT_SECURITY_POLICY, overrides);
  const effectiveSsh: SecurityPolicyMode = sshMode ?? policyState?.ssh_global ?? 'approve';

  const submit = async () => {
    if (!group || busy) return;
    setBusy(true);
    setError('');
    try {
      await api.saveGroupSecurityPolicy(group.id, { ...overrides, ssh_mode: sshMode });
      toast({ kind: 'success', title: '分组授权策略已保存', message: `已更新「${group.name}」` });
      await onRefresh();
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '保存分组授权策略失败');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={Boolean(group)}
      title={group ? `设置「${group.name}」的授权策略` : ''}
      subtitle="分组策略覆盖全局策略；设备上单独设置的策略会再覆盖分组策略。"
      icon={<ShieldCheck size={20} />}
      onClose={onClose}
      width={560}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
            取消
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={busy || loading || !dirty}>
            {busy ? <Spinner size={15} /> : <ShieldCheck size={15} />}
            {busy ? '正在保存…' : '保存授权策略'}
          </button>
        </>
      }
    >
      {group && (
        <div className="form-sections">
          <div className="inline-hint">
            <FolderOpen size={14} />
            分组「{group.name}」共 {group.host_count} 台主机；选择「继承」的等级沿用全局策略。
          </div>
          {error && <Alert kind="error">{error}</Alert>}
          {loading ? (
            <div className="inline-hint"><Spinner size={13} /> 正在读取分组授权策略…</div>
          ) : (
            <>
              <SecurityPolicyOverrideFields
                overrides={overrides}
                effective={effective}
                disabled={busy}
                onChange={setOverrides}
                sshOverride={sshMode}
                sshEffective={effectiveSsh}
                onSshChange={setSshMode}
              />
              <SecurityPolicyEffectiveText effective={effective} sshEffective={effectiveSsh} />
              <div className="inline-hint">
                <ShieldCheck size={14} />
                允许：直接自动放行；禁止：直接拒绝；审批：进入现有审批流程（密码箱获取始终需要人工审批）。
              </div>
            </>
          )}
        </div>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Hosts page
// ---------------------------------------------------------------------------

type GroupFilter = 'all' | 'ungrouped' | number;
type StatusFilter = 'all' | 'active' | 'history' | 'never';
type HostSort = 'group' | 'recent' | 'stale' | 'name' | 'created' | 'updated';

function compareHostNames(a: string, b: string): number {
  const rank = (value: string): number => {
    const first = Array.from(value.trimStart())[0] ?? '';
    if (/^\p{L}$/u.test(first)) return 0;
    if (/^\p{Nd}$/u.test(first)) return 1;
    return 2;
  };
  const ga = rank(a);
  const gb = rank(b);
  if (ga !== gb) return ga - gb;
  return a.localeCompare(b, 'zh-Hans-CN', { numeric: true });
}

const ACTIVITY_META: Record<HostInfo['activity'], { label: string; title: string }> = {
  active: { label: '活跃', title: '最近 30 天内手工连接过（打开内建 SSH 会话或系统终端）' },
  history: { label: '历史', title: '曾经手工连接过，但最近一次手工连接已超过 30 天' },
  never: { label: '未连接', title: '尚未手工连接过（Ping 探测不计入历史连接）' },
};

export function HostsPage({
  hosts,
  groups,
  proxies,
  keys,
  now,
  onRefresh,
  onOpenKey,
  onOpenImport,
  onGoKeys,
  onDeployKey,
  onConnectInTerminal,
  kindScope,
  onGoForwards,
  onPortForward,
}: Props) {
  const toast = useToast();
  const [selectedGroup, setSelectedGroup] = usePersistedState<GroupFilter>('hosts.group', 'all', (raw) => {
    if (raw === 'all' || raw === 'ungrouped') return raw;
    return typeof raw === 'number' && Number.isInteger(raw) && raw > 0 ? raw : 'all';
  });
  const [statusFilter, setStatusFilter] = usePersistedState<StatusFilter>('hosts.status', 'all', (raw) =>
    raw === 'all' || raw === 'active' || raw === 'history' || raw === 'never' ? raw : 'all',
  );
  const [filterQuery, setFilterQuery] = usePersistedState<string>('hosts.query', '', (raw) =>
    typeof raw === 'string' ? raw.slice(0, 500) : '',
  );
  const [sortBy, setSortBy] = usePersistedState<HostSort>('hosts.sort', 'group', (raw) =>
    raw === 'group' || raw === 'recent' || raw === 'stale' || raw === 'name' || raw === 'created' || raw === 'updated'
      ? raw
      : 'group',
  );
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<HostInfo | null>(null);
  const [createDefaultGroupId, setCreateDefaultGroupId] = useState<number | null>(null);
  const [deleting, setDeleting] = useState<HostInfo | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [testing, setTesting] = useState<Record<number, boolean>>({});
  const [revealed, setRevealed] = useState<{ host: HostInfo; password: string } | null>(null);
  const [revealBusy, setRevealBusy] = useState<number | null>(null);

  const [groupModal, setGroupModal] = useState<{ mode: 'create' | 'rename'; group: HostGroup | null } | null>(null);
  const [deletingGroup, setDeletingGroup] = useState<HostGroup | null>(null);
  const [deleteGroupBusy, setDeleteGroupBusy] = useState(false);
  const [addingToGroup, setAddingToGroup] = useState<HostGroup | null>(null);
  const [movingHost, setMovingHost] = useState<HostInfo | null>(null);
  const [jumpGroup, setJumpGroup] = useState<HostGroup | null>(null);
  const [policyGroup, setPolicyGroup] = useState<HostGroup | null>(null);
  const [addressChoice, setAddressChoice] = useState<HostInfo | null>(null);

  // If the active group disappears (deleted elsewhere / poll refresh), fall back to "all".
  useEffect(() => {
    if (typeof selectedGroup === 'number' && !groups.some((g) => g.id === selectedGroup)) setSelectedGroup('all');
  }, [groups, selectedGroup]);

  const scopeHosts = useMemo(
    () => (kindScope === 'kubernetes' ? hosts.filter((h) => h.kind === 'kubernetes') : hosts),
    [hosts, kindScope],
  );
  const groupById = useMemo(() => new Map(groups.map((g) => [g.id, g])), [groups]);
  const activeGroup = typeof selectedGroup === 'number' ? groupById.get(selectedGroup) ?? null : null;
  const ungroupedCount = scopeHosts.filter((h) => h.group_id == null).length;
  const countInGroup = (gid: number) => scopeHosts.filter((h) => h.group_id === gid).length;

  const groupScopedHosts = useMemo(() => {
    if (selectedGroup === 'all') return scopeHosts;
    if (selectedGroup === 'ungrouped') return scopeHosts.filter((h) => h.group_id == null);
    return scopeHosts.filter((h) => h.group_id === selectedGroup);
  }, [scopeHosts, selectedGroup]);

  const statusCounts = useMemo(() => {
    const counts = { all: groupScopedHosts.length, active: 0, history: 0, never: 0 };
    for (const h of groupScopedHosts) {
      if (h.activity === 'active') counts.active += 1;
      else if (h.activity === 'history') counts.history += 1;
      else counts.never += 1;
    }
    return counts;
  }, [groupScopedHosts]);

  const sortedHosts = useMemo(() => {
    const order = new Map<number, number>();
    groups.forEach((g, i) => order.set(g.id, i));
    const byName = (a: HostInfo, b: HostInfo) => compareHostNames(a.name, b.name);
    const list = [...groupScopedHosts];
    list.sort((a, b) => {
      switch (sortBy) {
        case 'recent': {
          // Most recently connected first; never-connected hosts last.
          if (a.last_connected_at == null || b.last_connected_at == null) {
            if (a.last_connected_at == null && b.last_connected_at == null) return byName(a, b);
            return a.last_connected_at == null ? 1 : -1;
          }
          if (a.last_connected_at !== b.last_connected_at) return b.last_connected_at - a.last_connected_at;
          return byName(a, b);
        }
        case 'stale': {
          // History first: oldest last connection first; never-connected hosts after connected ones.
          if (a.last_connected_at == null || b.last_connected_at == null) {
            if (a.last_connected_at == null && b.last_connected_at == null) return byName(a, b);
            return a.last_connected_at == null ? 1 : -1;
          }
          if (a.last_connected_at !== b.last_connected_at) return a.last_connected_at - b.last_connected_at;
          return byName(a, b);
        }
        case 'name':
          return byName(a, b);
        case 'created':
          if (a.created_at !== b.created_at) return b.created_at - a.created_at;
          return byName(a, b);
        case 'updated':
          if (a.updated_at !== b.updated_at) return b.updated_at - a.updated_at;
          return byName(a, b);
        case 'group':
        default: {
          const ga = a.group_id != null ? order.get(a.group_id) ?? Number.MAX_SAFE_INTEGER - 1 : Number.MAX_SAFE_INTEGER;
          const gb = b.group_id != null ? order.get(b.group_id) ?? Number.MAX_SAFE_INTEGER - 1 : Number.MAX_SAFE_INTEGER;
          if (ga !== gb) return ga - gb;
          return byName(a, b);
        }
      }
    });
    return list;
  }, [groupScopedHosts, groups, sortBy]);

  const visibleHosts = useMemo(() => {
    const statusFiltered = statusFilter === 'all' ? sortedHosts : sortedHosts.filter((h) => h.activity === statusFilter);
    const query = filterQuery.trim().toLowerCase();
    if (!query) return statusFiltered;
    return statusFiltered.filter((h) => {
      const haystack = [
        h.name,
        h.hostname,
        ...(h.addresses ?? []).map((a) => a.address),
        h.username,
        h.group?.name ?? '',
        h.key?.name ?? '',
        h.notes,
        h.mac_address,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(query);
    });
  }, [sortedHosts, statusFilter, filterQuery]);

  const statusTabs: { id: StatusFilter; label: string; count: number }[] = [
    { id: 'all', label: '全部', count: statusCounts.all },
    { id: 'active', label: '活跃', count: statusCounts.active },
    { id: 'history', label: '历史', count: statusCounts.history },
    { id: 'never', label: '未连接', count: statusCounts.never },
  ];

  const openCreate = (groupId?: number | null) => {
    setEditing(null);
    const fallback = typeof selectedGroup === 'number' ? selectedGroup : null;
    setCreateDefaultGroupId(groupId !== undefined ? groupId : fallback);
    setModalOpen(true);
  };
  const openEdit = (host: HostInfo) => {
    setEditing(host);
    setCreateDefaultGroupId(null);
    setModalOpen(true);
  };

  const runTest = async (host: HostInfo) => {
    if (testing[host.id]) return;
    setTesting((prev) => ({ ...prev, [host.id]: true }));
    try {
      const res = await api.testHost(host.id);
      if (res.ok) {
        const aliveCount = (res.addresses ?? []).filter((item) => item.ok).length;
        toast({
          kind: 'success',
          title: res.via_proxy ? '经系统代理探测成功' : 'Ping 探测成功',
          message: `${host.name} · ${res.address || host.hostname} · ${res.latency_ms} ms${res.via_proxy ? ' · 经系统代理 TCP' : ''}${aliveCount > 1 ? `（${aliveCount} 个 IP 存活）` : ''}`,
        });
      } else {
        toast({
          kind: 'warning',
          title: '探测失败',
          message: `${host.name}：${res.error || '无法连通'}；请检查网络或系统代理后重试`,
        });
      }
      await onRefresh();
    } catch (e) {
      toast({ kind: 'error', title: '检测失败', message: e instanceof ApiError ? e.message : '请稍后重试' });
    } finally {
      setTesting((prev) => ({ ...prev, [host.id]: false }));
    }
  };

  const connectHost = (host: HostInfo) => {
    if (host.probe.status === 'failed') {
      toast({ kind: 'warning', title: '无法连接：探测失败', message: '最近一次探测未能连接到该主机，请先重新「检测连接」' });
      return;
    }
    const alive = aliveHostAddresses(host);
    if (alive.length > 1) {
      setAddressChoice(host);
      return;
    }
    onConnectInTerminal(host, alive.length === 1 ? alive[0].address : undefined);
  };

  const revealPassword = async (host: HostInfo) => {
    if (revealBusy != null) return;
    setRevealBusy(host.id);
    try {
      const res = await api.revealHostPassword(host.id);
      setRevealed({ host, password: res.password });
      await onRefresh();
    } catch (e) {
      toast({ kind: 'error', title: '无法查看密码', message: e instanceof ApiError ? e.message : '请稍后重试' });
    } finally {
      setRevealBusy(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleting || deleteBusy) return;
    setDeleteBusy(true);
    try {
      await api.deleteHost(deleting.id);
      await onRefresh();
      toast({ kind: 'success', title: '主机已删除', message: deleting.name });
      setDeleting(null);
    } catch (e) {
      toast({ kind: 'error', title: '删除失败', message: e instanceof ApiError ? e.message : '请稍后重试' });
    } finally {
      setDeleteBusy(false);
    }
  };

  const confirmDeleteGroup = async () => {
    if (!deletingGroup || deleteGroupBusy) return;
    setDeleteGroupBusy(true);
    try {
      const res = await api.deleteHostGroup(deletingGroup.id);
      await onRefresh();
      toast({
        kind: 'success',
        title: `分组「${deletingGroup.name}」已删除`,
        message: res.moved_hosts > 0 ? `${res.moved_hosts} 台主机已移至未分组，主机与凭据不受影响` : '分组内没有主机',
      });
      if (typeof selectedGroup === 'number' && selectedGroup === deletingGroup.id) {
        setSelectedGroup(res.moved_hosts > 0 ? 'ungrouped' : 'all');
      }
      setDeletingGroup(null);
    } catch (e) {
      toast({ kind: 'error', title: '删除分组失败', message: e instanceof ApiError ? e.message : '请稍后重试' });
    } finally {
      setDeleteGroupBusy(false);
    }
  };

  const keyAuthCount = scopeHosts.filter((h) => h.auth_type === 'key').length;
  const showGroupBar = true;
  const groupDeleteTargetCount = deletingGroup ? countInGroup(deletingGroup.id) : 0;

  return (
    <div className="page-stack">
      <div className="page-actions">
        <div className="page-actions-info">
          <strong>{scopeHosts.length}</strong> 台{kindScope === 'kubernetes' ? ' Kubernetes（K8s）' : '远程'}主机
          {groups.length > 0 && <span className="page-actions-sub">· {groups.length} 个分组</span>}
          {scopeHosts.length > 0 && (
            <span className="page-actions-sub">
              · {keyAuthCount} 台使用密钥认证 · {scopeHosts.length - keyAuthCount} 台使用密码认证
            </span>
          )}
        </div>
        <div className="page-actions-right">
          {kindScope === 'kubernetes' ? (
            <button type="button" className="btn btn-secondary" onClick={onGoForwards}>
              <Network size={15} /> 端口映射
            </button>
          ) : hosts.length === 0 ? (
            <button type="button" className="btn btn-secondary" onClick={() => onOpenImport(typeof selectedGroup === 'number' ? selectedGroup : null)}>
              <FolderOpen size={15} /> 从 ~/.ssh 导入
            </button>
          ) : null}
          <button type="button" className="btn btn-primary" onClick={() => openCreate()}>
            <Plus size={16} /> {kindScope === 'kubernetes' ? '添加 Kubernetes 主机' : '添加主机'}
          </button>
        </div>
      </div>

      {kindScope === 'kubernetes' && (
        <div className="card kube-host-banner">
          <span className="kube-host-banner-icon">
            <Boxes size={18} />
          </span>
          <div className="kube-host-banner-text">
            <strong>
              Kubernetes（K8s）主机管理
              <HelpTip>这里只列出类型为 Kubernetes 的主机；可像普通主机一样分组、绑定跳板机、使用内建 SSH（支持跳板链）、部署公钥与创建端口映射。</HelpTip>
            </strong>
            <span>仅显示 Kubernetes 类型主机</span>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onGoForwards}>
            <Network size={14} /> 管理端口映射
          </button>
        </div>
      )}

      {showGroupBar && (
        <div className="card group-bar">
          <div className="group-chips" role="tablist" aria-label="主机分组">
            <button type="button" role="tab" aria-selected={selectedGroup === 'all'} className={cx('group-chip', selectedGroup === 'all' && 'group-chip-active')} onClick={() => setSelectedGroup('all')}>
              <Layers size={14} />
              <span className="group-chip-name">全部</span>
              <em>{scopeHosts.length}</em>
            </button>
            {groups.map((g) => (
              <button key={g.id} type="button" role="tab" aria-selected={selectedGroup === g.id} className={cx('group-chip', selectedGroup === g.id && 'group-chip-active')} onClick={() => setSelectedGroup(g.id)} title={g.name}>
                <FolderOpen size={14} />
                <span className="group-chip-name">{g.name}</span>
                <em>{countInGroup(g.id)}</em>
              </button>
            ))}
            {(groups.length > 0 || ungroupedCount > 0) && (
              <button type="button" role="tab" aria-selected={selectedGroup === 'ungrouped'} className={cx('group-chip', selectedGroup === 'ungrouped' && 'group-chip-active')} onClick={() => setSelectedGroup('ungrouped')}>
                <span className="group-chip-name">未分组</span>
                <em>{ungroupedCount}</em>
              </button>
            )}
          </div>
          <button type="button" className="btn btn-secondary btn-sm group-add-btn" onClick={() => setGroupModal({ mode: 'create', group: null })}>
            <FolderPlus size={14} /> 新建分组
          </button>
        </div>
      )}

      {activeGroup && (
        <div className="card group-context">
          <div className="group-context-main">
            <span className="group-context-icon">
              <FolderOpen size={18} />
            </span>
            <div>
              <div className="group-context-title">{activeGroup.name}</div>
              <div className="group-context-sub">
                {groupScopedHosts.length} 台主机 · 创建于 {formatDate(activeGroup.created_at)}
              </div>
            </div>
          </div>
          <div className="group-context-actions">
            <button type="button" className="btn btn-primary btn-sm" onClick={() => openCreate(activeGroup.id)}>
              <Plus size={14} /> 添加主机
            </button>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setAddingToGroup(activeGroup)}>
              <UserPlus size={14} /> 从其他分组添加
            </button>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setJumpGroup(activeGroup)}>
              <Waypoints size={14} /> 设置跳板机
            </button>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setPolicyGroup(activeGroup)}>
              <ShieldCheck size={14} /> 授权策略
            </button>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setGroupModal({ mode: 'rename', group: activeGroup })}>
              <Pencil size={14} /> 重命名
            </button>
            <button type="button" className="btn btn-danger-outline btn-sm" onClick={() => setDeletingGroup(activeGroup)}>
              <Trash2 size={14} /> 删除分组
            </button>
          </div>
        </div>
      )}

      {selectedGroup === 'ungrouped' && scopeHosts.length > 0 && (
        <div className="card group-context group-context-muted">
          <div className="group-context-main">
            <span className="group-context-icon group-context-icon-muted">
              <Layers size={18} />
            </span>
            <div>
              <div className="group-context-title">未分组主机</div>
              <div className="group-context-sub">{ungroupedCount} 台主机尚未归入分组，可在主机卡片上点击「加入分组」整理。</div>
            </div>
          </div>
        </div>
      )}

      {scopeHosts.length > 0 && (
        <div className="host-toolbar">
          <div className="host-toolbar-left">
            <div className="filter-tabs host-status-tabs" role="tablist" aria-label="按活跃状态筛选主机">
              {statusTabs.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={statusFilter === t.id}
                  className={cx('filter-tab', statusFilter === t.id && 'filter-tab-active')}
                  onClick={() => setStatusFilter(t.id)}
                >
                  {t.label}
                  <span className="filter-count">{t.count}</span>
                </button>
              ))}
            </div>
            <div className="host-filter-box">
              <Search size={14} />
              <input
                className="input host-filter-input"
                value={filterQuery}
                onChange={(e) => setFilterQuery(e.target.value)}
                placeholder="过滤主机名称、IP、用户、分组…"
                aria-label="过滤主机"
                spellCheck={false}
                autoComplete="off"
              />
              {filterQuery && (
                <button
                  type="button"
                  className="host-filter-clear"
                  onClick={() => setFilterQuery('')}
                  title="清除过滤"
                  aria-label="清除过滤"
                >
                  <X size={13} />
                </button>
              )}
            </div>
          </div>
          <div className="host-sort">
            <span className="host-sort-label">
              <ArrowUpDown size={14} /> 排序
            </span>
            <select
              className="select input-sm host-sort-select"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as HostSort)}
              aria-label="主机排序方式"
            >
              <option value="group">分组顺序（默认）</option>
              <option value="recent">最近活跃优先</option>
              <option value="stale">历史最久优先</option>
              <option value="name">名称（先字母后数字）</option>
              <option value="created">最近创建优先</option>
              <option value="updated">最近更新优先</option>
            </select>
          </div>
        </div>
      )}

      {scopeHosts.length === 0 ? (
        <div className="card">
          {kindScope === 'kubernetes' ? (
            <EmptyState
              icon={<Boxes size={26} />}
              title="还没有 Kubernetes 主机"
              description="登记 Kubernetes 节点，统一管理密钥、跳板关系与端口映射。"
              action={
                <button type="button" className="btn btn-primary" onClick={() => openCreate(activeGroup?.id ?? null)}>
                  <Plus size={16} /> 添加第一台 Kubernetes 主机
                </button>
              }
            />
          ) : (
          <EmptyState
            icon={<Server size={26} />}
            title="还没有登记远程主机"
            description={
              groups.length > 0
                ? '选择分组后可在组内新建主机，或直接添加主机。'
                : '登记服务器并绑定密钥或密码，可检测连通性并从 ~/.ssh 导入。'
            }
            action={
              <div className="empty-actions">
                <button type="button" className="btn btn-primary" onClick={() => openCreate(activeGroup?.id ?? null)}>
                  <Plus size={16} /> {activeGroup ? `在「${activeGroup.name}」中新建主机` : '添加第一台主机'}
                </button>
                {hosts.length === 0 && (
                  <button type="button" className="btn btn-secondary" onClick={() => onOpenImport(typeof selectedGroup === 'number' ? selectedGroup : null)}>
                    <FolderOpen size={15} /> 从 ~/.ssh 导入
                  </button>
                )}
              </div>
            }
          />
          )}
        </div>
      ) : groupScopedHosts.length === 0 ? (
        <div className="card">
          {activeGroup ? (
            <EmptyState
              icon={<FolderOpen size={26} />}
              title={`「${activeGroup.name}」中还没有主机`}
              description="可以直接在这个分组内新建主机，或把未分组、其他分组的主机添加进来。"
              action={
                <div className="empty-actions">
                  <button type="button" className="btn btn-primary" onClick={() => openCreate(activeGroup.id)}>
                    <Plus size={16} /> 新建主机
                  </button>
                  <button type="button" className="btn btn-secondary" onClick={() => setAddingToGroup(activeGroup)}>
                    <UserPlus size={15} /> 从其他分组添加
                  </button>
                </div>
              }
            />
          ) : (
            <EmptyState
              compact
              icon={<Layers size={22} />}
              title="没有未分组的主机"
              description="所有主机都已归入分组。"
              action={
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => setSelectedGroup('all')}>
                  查看全部主机
                </button>
              }
            />
          )}
        </div>
      ) : visibleHosts.length === 0 ? (
        <div className="card">
          <EmptyState
            compact
            icon={<ArrowUpDown size={22} />}
            title={filterQuery.trim() ? '没有匹配过滤条件的主机' : '没有符合筛选条件的主机'}
            description={
              filterQuery.trim()
                ? `没有找到名称、IP、用户、分组或备注匹配「${filterQuery.trim()}」的主机。`
                : statusFilter === 'never'
                  ? '当前范围内所有主机都手工连接过了，没有「未连接」状态的主机。'
                  : statusFilter === 'history'
                    ? '当前范围内没有超过 30 天未手工连接的「历史」主机。Ping 探测不会更新历史连接。'
                    : '当前范围内没有最近 30 天内手工连接过的「活跃」主机。打开内建 SSH 会话或系统终端后会更新活跃状态。'
            }
            action={
              <div className="empty-actions">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => {
                    setStatusFilter('all');
                    if (filterQuery.trim()) setFilterQuery('');
                  }}
                >
                  查看全部主机
                </button>
                {activeGroup && (
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => openCreate(activeGroup.id)}>
                    <Plus size={14} /> 在分组中新建主机
                  </button>
                )}
              </div>
            }
          />
        </div>
      ) : (
        <div className="host-grid">
          {visibleHosts.map((host) => {
            const isTesting = Boolean(testing[host.id]);
            return (
              <article key={host.id} className="card host-card host-card-compact">
                {(() => {
                  const probe = host.probe ?? { status: 'unknown' as const, at: null, latency_ms: null, error: '', banner: '' };
                  const probeFailed = probe.status === 'failed';
                  const addresses = host.addresses ?? [];
                  const aliveAddresses = aliveHostAddresses(host);
                  const probeAddressesText =
                    addresses.length > 1
                      ? `；地址状态：${addresses
                          .map((item) => `${item.address} ${item.probe.status === 'ok' ? `存活(${item.probe.latency_ms ?? 0}ms)` : item.probe.status === 'failed' ? '失败' : '未探测'}`)
                          .join(' / ')}`
                      : '';
                  const keyAuth = host.auth_type === 'key';
                  const jumpRelation = host.proxy_id != null
                    ? {
                        tone: 'steel',
                        icon: <Network size={14} />,
                        title: `默认经代理「${host.proxy?.name ?? '#' + host.proxy_id}」连接${host.proxy ? `（${host.proxy.type} ${host.proxy.host}:${host.proxy.port}）` : ''}`,
                      }
                    : host.jump_host_id != null
                    ? host.uses_jump
                      ? {
                          tone: 'steel',
                          icon: <Route size={14} />,
                          title: `经跳板机（${host.jump_chain.length} 级）：${host.jump_chain
                            .map((c) => `${c.name}（${c.target}）`)
                            .join(' → ')} → 目标主机`,
                        }
                      : {
                          tone: 'warn',
                          icon: <TriangleAlert size={14} />,
                          title: `跳板机关系异常：${host.jump_error ?? '配置无效'}`,
                        }
                    : host.global_jump_skipped
                      ? { tone: 'muted', icon: <Cable size={14} />, title: '内网设备：已跳过全局跳板机代理（与当前本机位于同一内网网段，直接连接）' }
                      : host.uses_jump
                        ? {
                            tone: 'steel',
                            icon: <Route size={14} />,
                            title: `经全局跳板机（${host.jump_chain.length} 级）：${host.jump_chain
                              .map((c) => `${c.name}（${c.target}）`)
                              .join(' → ')} → 目标主机`,
                          }
                        : host.jump_error
                          ? { tone: 'warn', icon: <TriangleAlert size={14} />, title: `全局跳板机关系异常：${host.jump_error}` }
                          : { tone: 'muted', icon: <Cable size={14} />, title: '直连：不经过跳板机' };
                  const activityMeta = ACTIVITY_META[host.activity] ?? ACTIVITY_META.never;
                  const activityTitle = `${activityMeta.label}：${activityMeta.title}${
                    host.last_connected_at ? `；上次手工连接：${relativeTime(host.last_connected_at, now)}` : ''
                  }`;
                  const activityTone = host.activity === 'active' ? 'moss' : host.activity === 'history' ? 'warn' : 'muted';
                  const activityIcon =
                    host.activity === 'active' ? <Activity size={14} /> : host.activity === 'history' ? <History size={14} /> : <CircleDashed size={14} />;
                  const probeTone = probeFailed ? 'danger' : probe.status === 'ok' ? 'moss' : 'muted';
                  const probeTitle = probeFailed
                    ? `${probe.via_proxy ? '经系统代理探测' : 'Ping 探测'}失败：${probe.error || '无法连通'}${probe.at ? `（${relativeTime(probe.at, now)}）` : ''}。已禁用「连接」；重新探测成功后会恢复${probeAddressesText}`
                    : probe.status === 'ok'
                      ? `${probe.via_proxy ? '经系统代理 TCP 探测' : 'Ping 探测'}正常：${probe.latency_ms ?? 0} ms${probe.at ? `（${relativeTime(probe.at, now)}）` : ''}${probeAddressesText}`
                      : `尚未探测：点击探测图标测试连通性；未探测前仍可尝试连接${probeAddressesText}`;
                  const authTitle = keyAuth
                    ? host.key
                      ? `密钥认证：${host.key.name}（${host.key.type_label}）${host.key.active ? '' : ' · 密钥已失效，内建终端无法连接'} · 点击查看密钥`
                      : '密钥认证：尚未绑定认证密钥，内建终端无法连接 · 点击编辑主机'
                    : '密码认证：登录密码已加密保存 · 点击查看密码';
                  const summaryTitle = keyAuth
                    ? host.key
                      ? `绑定密钥：${host.key.name} · ${host.key.type_label} · ${host.key.fingerprint}${host.key.active ? '' : '（密钥已失效）'}`
                      : '尚未绑定认证密钥：内建 SSH 终端无法连接，请点击顶部密钥图标编辑主机'
                    : '登录密码已使用主密码加密保存在保险库中；点击眼睛或顶部锁图标查看';
                  const connectTitle = probeFailed
                    ? `无法连接：最近一次 Ping 探测失败（${probe.error || '无法 Ping 通'}）。请先重新探测，成功后才能连接`
                    : aliveAddresses.length > 1
                      ? `多个 IP 探测存活（${aliveAddresses.map((item) => item.address).join('、')}），点击选择本次连接地址`
                      : aliveAddresses.length === 1 && aliveAddresses[0].address !== host.hostname
                        ? `连接：将根据探测结果自动使用存活地址 ${aliveAddresses[0].address}`
                        : '连接：在内建 SSH 终端中打开会话（使用保险库中的密钥或登录密码，支持多级跳板链）';
                  const connectDisabled = probeFailed;
                  return (
                    <>
                      <div className="host-card-head">
                        <span className="host-icon">
                          <Server size={18} />
                        </span>
                        <div className="host-title">
                          <h3 title={host.hostname && host.hostname !== host.name ? `${host.name} · ${host.hostname}` : host.name}>
                            <span className="host-name">{host.name}</span>
                            {host.hostname && host.hostname !== host.name && (
                              <span className="host-ip mono" title={`地址：${host.hostname}`}>{host.hostname}</span>
                            )}
                          </h3>
                          <div className="host-conn-line">
                            <span className="mono host-conn-addr" title={`${hostConn(host)}${probeAddressesText}`}>
                              {hostConn(host)}
                            </span>
                            {(host.extra_ips?.length ?? 0) > 0 && (
                              <span className="host-ip-more" title={`共 ${addresses.length} 个地址${probeAddressesText}`}>
                                +{host.extra_ips?.length ?? 0} IP
                              </span>
                            )}
                            <span className="host-conn-sep">·</span>
                            <span className="host-conn-group" title={`分组：${host.group?.name ?? '未分组'}`}>
                              <FolderOpen size={11} /> {host.group?.name ?? '未分组'}
                            </span>
                          </div>
                        </div>
                        <div className="host-status-icons">
                          {host.kind === 'kubernetes' && (
                            <span className="host-status-icon tone-steel" title="主机类型：Kubernetes（K8s）">
                              <Boxes size={14} />
                            </span>
                          )}
                          {keyAuth ? (
                            <button
                              type="button"
                              className={cx('host-status-icon', host.key ? (host.key.active ? 'tone-steel' : 'tone-warn') : 'tone-warn')}
                              title={authTitle}
                              aria-label={authTitle}
                              onClick={() => {
                                if (host.key) onOpenKey(host.key.id);
                                else openEdit(host);
                              }}
                            >
                              <KeyRound size={14} />
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="host-status-icon tone-brass"
                              title={authTitle}
                              aria-label={authTitle}
                              onClick={() => void revealPassword(host)}
                              disabled={revealBusy === host.id}
                            >
                              {revealBusy === host.id ? <Spinner size={13} /> : <Lock size={14} />}
                            </button>
                          )}
                          {host.is_jump && (
                            <span
                              className="host-status-icon tone-brass"
                              title={`跳板机角色：${host.jump_dependent_count > 0 ? `被 ${host.jump_dependent_count} 台主机用作跳转节点` : '尚未被其他主机使用'}`}
                            >
                              <Waypoints size={14} />
                            </span>
                          )}
                          <span className={cx('host-status-icon', `tone-${jumpRelation.tone}`)} title={jumpRelation.title}>
                            {jumpRelation.icon}
                          </span>
                          <span className={cx('host-status-icon', `tone-${activityTone}`)} title={activityTitle}>
                            {activityIcon}
                          </span>
                          <span className={cx('host-status-icon', `tone-${probeTone}`)} title={probeTitle}>
                            {probeFailed ? <WifiOff size={14} /> : <Wifi size={14} />}
                          </span>
                          {host.notes && (
                            <span className="host-status-icon tone-muted" title={`备注：${host.notes}`}>
                              <StickyNote size={14} />
                            </span>
                          )}
                        </div>
                        <div className="host-head-tools">
                          <IconButton label="编辑主机" onClick={() => openEdit(host)}>
                            <Pencil size={15} />
                          </IconButton>
                          <IconButton label="删除主机" variant="danger" onClick={() => setDeleting(host)}>
                            <Trash2 size={15} />
                          </IconButton>
                        </div>
                      </div>

                      <div className="host-summary-row" title={summaryTitle}>
                        {keyAuth ? (
                          host.key ? (
                            <>
                              <span className={cx('host-summary-icon', host.key.active ? '' : 'is-warn')}>
                                <KeyRound size={13} />
                              </span>
                              <span className="host-summary-name">{host.key.name}</span>
                              <span className="mono host-summary-fp">{shortFingerprint(host.key.fingerprint)}</span>
                              <span className={cx('host-summary-dot', host.key.active ? 'moss' : 'danger')} />
                            </>
                          ) : (
                            <>
                              <span className="host-summary-icon is-warn">
                                <CircleAlert size={13} />
                              </span>
                              <span className="host-summary-missing">尚未绑定认证密钥</span>
                            </>
                          )
                        ) : (
                          <>
                            <span className="host-summary-icon is-brass">
                              <Lock size={13} />
                            </span>
                            <span className="host-summary-name">登录密码</span>
                            <span className="mono host-summary-fp">••••••••••</span>
                            <button
                              type="button"
                              className="icon-btn host-summary-eye"
                              title="查看登录密码"
                              aria-label="查看登录密码"
                              onClick={(e) => {
                                e.stopPropagation();
                                void revealPassword(host);
                              }}
                              disabled={revealBusy === host.id}
                            >
                              {revealBusy === host.id ? <Spinner size={13} /> : <Eye size={14} />}
                            </button>
                          </>
                        )}
                      </div>

                      <div className="host-card-foot">
                        <div className="host-card-actions">
                          <span className="host-connect-wrap" title={connectTitle}>
                            <button
                              type="button"
                              className="btn btn-dark btn-sm host-connect-btn"
                              onClick={() => connectHost(host)}
                              disabled={connectDisabled}
                              aria-label="连接"
                              aria-disabled={probeFailed}
                            >
                              <Terminal size={15} />
                              连接
                            </button>
                          </span>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm host-probe-btn"
                            onClick={() => void runTest(host)}
                            disabled={isTesting}
                            title={
                              isTesting
                                ? '正在探测…'
                                : '检测连接：直连目标使用 ICMP Ping，经系统代理的目标使用代理 TCP 连通性探测（3 秒超时，不登录、不发送凭据）；探测失败会禁用「连接」'
                            }
                            aria-label="检测连接"
                          >
                            {isTesting ? <Spinner size={15} /> : <Wifi size={15} />}
                          </button>
                        </div>
                        <div className="host-foot-tools">
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm host-forward-icon"
                            onClick={() => onPortForward?.(host)}
                            title="SSH 端口映射：经该主机 / 跳板链把本地端口转发到远端服务"
                            aria-label="端口映射"
                          >
                            <Network size={15} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm host-deploy-icon"
                            onClick={() => onDeployKey(host)}
                            title="通过密码部署公钥到该主机（追加到远端 ~/.ssh/authorized_keys）"
                            aria-label="部署公钥"
                          >
                            <Upload size={15} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm host-move-icon"
                            onClick={() => setMovingHost(host)}
                            title={`${host.group ? '移动到分组' : '加入分组'}（当前：${host.group?.name ?? '未分组'}）`}
                            aria-label="移动主机分组"
                          >
                            <ArrowRightLeft size={15} />
                          </button>
                        </div>
                      </div>
                    </>
                  );
                })()}
              </article>
            );
          })}
        </div>
      )}

      <div className="page-footnote page-footnote-compact">
        <KeyRound size={14} />
        <span>内建 SSH 连接与安全说明</span>
        <HelpTip label="主机连接与安全说明">
          「连接」会在内建 SSH 终端使用保险库凭据认证，支持多级跳板链并逐跳使用 Keybox known_hosts 数据库校验（可按主机忽略）；凭据只在进程内存中使用，不写入命令或日志。
          <br />
          系统代理开启时，外部或公司内网目标经 SOCKS5 / HTTP CONNECT 访问，本机与同内网直连；也可在「代理设置」页保存多个自定义代理（HTTP CONNECT / SOCKS5 / SOCKS4 / SOCKS4a），按主机或单个 IP 选择；探测失败的主机禁止连接。
          <br />
          只有手工打开会话才计入历史连接；部署按钮通过服务器密码把公钥追加到远端 <code>authorized_keys</code>。分组、跳板角色与关系不会修改目标服务器。
        </HelpTip>
      </div>

      <HostAddressModal
        host={addressChoice}
        onClose={() => setAddressChoice(null)}
        onSelect={(address) => {
          const target = addressChoice;
          setAddressChoice(null);
          if (target) onConnectInTerminal(target, address);
        }}
      />

      <HostModal
        open={modalOpen}
        host={editing}
        keys={keys}
        groups={groups}
        proxies={proxies}
        allHosts={hosts}
        defaultGroupId={createDefaultGroupId}
        defaultKind={kindScope ?? 'standard'}
        onClose={() => setModalOpen(false)}
        onSaved={onRefresh}
        onGoKeys={onGoKeys}
      />

      <GroupNameModal
        state={groupModal}
        onClose={() => setGroupModal(null)}
        onRefresh={onRefresh}
        onCreated={(g) => setSelectedGroup(g.id)}
      />

      <MoveHostModal host={movingHost} groups={groups} hosts={hosts} onClose={() => setMovingHost(null)} onRefresh={onRefresh} />

      <AddExistingModal group={addingToGroup} hosts={scopeHosts} onClose={() => setAddingToGroup(null)} onRefresh={onRefresh} />

      <GroupJumpModal group={jumpGroup} hosts={hosts} onClose={() => setJumpGroup(null)} onRefresh={onRefresh} />

      <GroupPolicyModal group={policyGroup} onClose={() => setPolicyGroup(null)} onRefresh={onRefresh} />

      <ConfirmDialog
        open={Boolean(deleting)}
        danger
        busy={deleteBusy}
        icon={<Trash2 size={20} />}
        title="删除这台远程主机？"
        confirmLabel="删除主机"
        message={
          deleting ? (
            <div className="stack-12">
              <p>
                <strong>{deleting.name}</strong>（<span className="mono">{hostConn(deleting)}</span>）将从主机列表中移除。
              </p>
              {deleting.jump_dependent_count > 0 && (
                <p className="danger-text">
                  有 {deleting.jump_dependent_count} 台主机
                  {hosts.filter((h) => hostUsesJump(h, deleting.id)).length > 0
                    ? `（${hosts
                        .filter((h) => hostUsesJump(h, deleting.id))
                        .map((h) => h.name)
                        .join('、')}）`
                    : ''}
                  正在经它跳转，删除后这些主机将改为直连。
                </p>
              )}
              <p className="muted">只删除 Keybox 中保存的主机记录与凭据，不会对目标服务器做任何改动。</p>
            </div>
          ) : null
        }
        onClose={() => setDeleting(null)}
        onConfirm={() => void confirmDelete()}
      />

      <ConfirmDialog
        open={Boolean(deletingGroup)}
        danger
        busy={deleteGroupBusy}
        icon={<FolderPlus size={20} />}
        title={deletingGroup ? `删除分组「${deletingGroup.name}」？` : '删除分组？'}
        confirmLabel="删除分组"
        message={
          deletingGroup ? (
            <div className="stack-12">
              <p>
                分组 <strong>{deletingGroup.name}</strong> 将被删除。
                {groupDeleteTargetCount > 0 ? (
                  <>
                    {' '}
                    组内 <strong>{groupDeleteTargetCount}</strong> 台主机会移至「未分组」，主机记录、登录密码与密钥绑定都会保留。
                  </>
                ) : (
                  ' 该分组目前没有主机。'
                )}
              </p>
              <p className="muted">分组名称删除后无法恢复；主机可随时重新加入其他分组。</p>
            </div>
          ) : null
        }
        onClose={() => setDeletingGroup(null)}
        onConfirm={() => void confirmDeleteGroup()}
      />

      <Modal
        open={Boolean(revealed)}
        title="主机登录密码"
        subtitle={revealed ? `${revealed.host.name} · ${hostConn(revealed.host)}` : undefined}
        icon={<Eye size={20} />}
        onClose={() => setRevealed(null)}
        width={500}
        footer={
          <button type="button" className="btn btn-primary" onClick={() => setRevealed(null)}>
            关闭
          </button>
        }
      >
        {revealed && (
          <div className="stack-16">
            <div className="secret-reveal">
              <div className="secret-reveal-head">
                <span className="secret-reveal-title">保存的登录密码</span>
                <CopyButton text={revealed.password} label="复制密码" toastText="密码已复制到剪贴板" />
              </div>
              <code className="secret-reveal-value selectable">{revealed.password}</code>
            </div>
            <Alert kind="info">本次查看已记入活动日志。请通过安全渠道使用密码，避免在共享屏幕上长时间停留。</Alert>
          </div>
        )}
      </Modal>
    </div>
  );
}
