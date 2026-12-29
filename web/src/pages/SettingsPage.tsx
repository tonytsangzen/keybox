import { useEffect, useState } from 'react';
import { Activity, Boxes, FolderOpen, KeyRound, KeySquare, Save, Server, ShieldCheck, SquareTerminal, Timer, Upload, Waypoints, Wifi } from 'lucide-react';
import { api, ApiError } from '../api';
import type {
  HostInfo,
  HostProbeSettings,
  NetworkSettings,
  SecurityPolicies,
  SecurityPolicyMode,
  SecurityPolicyModes,
  SecurityPolicyOverrides,
  SshTakeoverStatus,
} from '../types';
import { Alert, HelpTip, Spinner, Toggle, cx, useToast } from '../components/ui';
import { formatTtl } from '../lib/format';
import { AiConfigPanel } from './AiPage';

interface Props {
  sshDir: string;
  kubeDir: string;
  keyCount: number;
  hostCount: number;
  hosts: HostInfo[];
  onOpenHostImport: () => void;
  onOpenSshImport: () => void;
  onOpenKubeImport: () => void;
  onOpenAutoLock: () => void;
  onOpenMasterPassword: () => void;
  onRefresh?: () => Promise<void>;
}

const SECURITY_LEVELS: Array<'none' | 'low' | 'high'> = ['none', 'low', 'high'];
const SECURITY_MODES: SecurityPolicyMode[] = ['allow', 'deny', 'approve'];

function securityRiskLabel(level: 'none' | 'low' | 'high'): string {
  return level === 'none' ? '无风险' : level === 'low' ? '低风险' : '高风险';
}

function securityModeLabel(mode: SecurityPolicyMode): string {
  return mode === 'allow' ? '允许' : mode === 'deny' ? '禁止' : '审批';
}

function SecurityPolicyOverrideRow({
  name,
  sub,
  overrides,
  effective,
  sshOverride,
  sshEffective,
  busy,
  onSave,
  onSaveSsh,
}: {
  name: string;
  sub?: string;
  overrides: SecurityPolicyOverrides;
  effective: SecurityPolicyModes;
  sshOverride: SecurityPolicyMode | null;
  sshEffective: SecurityPolicyMode;
  busy: boolean;
  onSave: (next: SecurityPolicyOverrides) => Promise<void>;
  onSaveSsh: (mode: SecurityPolicyMode | null) => Promise<void>;
}) {
  return (
    <div className="policy-scope-row">
      <div className="policy-scope-identity">
        <strong title={name}>{name}</strong>
        {sub && <span>{sub}</span>}
      </div>
      <div className="policy-scope-levels">
        {SECURITY_LEVELS.map((level) => (
          <label key={level} className="policy-override-cell">
            <span className="policy-level-mini">{securityRiskLabel(level)}</span>
            <select
              className="select input-sm policy-mode-select"
              value={overrides[level] ?? ''}
              disabled={busy}
              title={`${securityRiskLabel(level)}当前生效：${securityModeLabel(effective[level])}`}
              aria-label={`${name} ${securityRiskLabel(level)}策略`}
              onChange={(e) => {
                const raw = e.target.value;
                void onSave({ ...overrides, [level]: raw === '' ? null : (raw as SecurityPolicyMode) });
              }}
            >
              <option value="">继承</option>
              {SECURITY_MODES.map((mode) => (
                <option key={mode} value={mode}>
                  {securityModeLabel(mode)}
                </option>
              ))}
            </select>
            <span className="policy-effective-mini">生效：{securityModeLabel(effective[level])}</span>
          </label>
        ))}
        <label className="policy-override-cell policy-override-cell-ssh">
          <span className="policy-level-mini">SSH 接管</span>
          <select
            className="select input-sm policy-mode-select"
            value={sshOverride ?? ''}
            disabled={busy}
            title={`SSH 接管当前生效：${securityModeLabel(sshEffective)}`}
            aria-label={`${name} SSH 接管策略`}
            onChange={(e) => {
              const raw = e.target.value;
              void onSaveSsh(raw === '' ? null : (raw as SecurityPolicyMode));
            }}
          >
            <option value="">继承</option>
            {SECURITY_MODES.map((mode) => (
              <option key={mode} value={mode}>
                {securityModeLabel(mode)}
              </option>
            ))}
          </select>
          <span className="policy-effective-mini">生效：{securityModeLabel(sshEffective)}</span>
        </label>
      </div>
    </div>
  );
}

export function SettingsPage({
  sshDir,
  kubeDir,
  keyCount,
  hostCount,
  hosts,
  onOpenHostImport,
  onOpenSshImport,
  onOpenKubeImport,
  onOpenAutoLock,
  onOpenMasterPassword,
  onRefresh,
}: Props) {
  const toast = useToast();
  const [net, setNet] = useState<NetworkSettings | null>(null);
  const [globalJumpId, setGlobalJumpId] = useState('');
  const [skipProxy, setSkipProxy] = useState(false);
  const [useSystemProxy, setUseSystemProxy] = useState(true);
  const [netLoading, setNetLoading] = useState(true);
  const [netBusy, setNetBusy] = useState(false);
  const [netError, setNetError] = useState('');
  const [probeSettings, setProbeSettings] = useState<HostProbeSettings | null>(null);
  const [probeBusy, setProbeBusy] = useState(false);
  const [probeError, setProbeError] = useState('');
  const [policies, setPolicies] = useState<SecurityPolicies | null>(null);
  const [policyLoading, setPolicyLoading] = useState(true);
  const [policyBusy, setPolicyBusy] = useState<string | null>(null);
  const [policyError, setPolicyError] = useState('');
  const [takeover, setTakeover] = useState<SshTakeoverStatus | null>(null);
  const [takeoverBusy, setTakeoverBusy] = useState(false);
  const [takeoverError, setTakeoverError] = useState('');
  const [takeoverWarnings, setTakeoverWarnings] = useState<string[]>([]);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const [res, probeRes, policyRes, takeoverRes] = await Promise.all([
          api.getNetworkSettings(),
          api.getHostProbeSettings(),
          api.getSecurityPolicies(),
          api.getSshTakeoverStatus(),
        ]);
        if (cancelled) return;
        setNet(res);
        setGlobalJumpId(res.global_jump_host_id != null ? String(res.global_jump_host_id) : '');
        setSkipProxy(res.skip_proxy_for_local_network);
        setUseSystemProxy(res.use_system_proxy);
        setProbeSettings(probeRes);
        setPolicies(policyRes);
        setTakeover(takeoverRes);
        setNetError('');
        setProbeError('');
        setPolicyError('');
      } catch (e) {
        if (!cancelled) setNetError(e instanceof ApiError ? e.message : '无法加载网络、主机扫描或安全策略设置');
      } finally {
        if (!cancelled) {
          setNetLoading(false);
          setPolicyLoading(false);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const saveGlobalSshPolicy = async (mode: SecurityPolicyMode) => {
    if (!policies || policyBusy) return;
    setPolicyBusy('global-ssh');
    setPolicyError('');
    try {
      const res = await api.saveGlobalSecurityPolicy({ ...policies.global, ssh_mode: mode });
      setPolicies(res);
    } catch (e) {
      setPolicyError(e instanceof ApiError ? e.message : '保存全局 SSH 接管策略失败');
    } finally {
      setPolicyBusy(null);
    }
  };

  const saveGlobalPolicy = async (level: 'none' | 'low' | 'high', mode: SecurityPolicyMode) => {
    if (!policies || policyBusy) return;
    const next: SecurityPolicyModes = { ...policies.global, [level]: mode };
    setPolicyBusy('global');
    setPolicyError('');
    try {
      const res = await api.saveGlobalSecurityPolicy(next);
      setPolicies(res);
    } catch (e) {
      setPolicyError(e instanceof ApiError ? e.message : '保存全局安全策略失败');
    } finally {
      setPolicyBusy(null);
    }
  };

  const saveScopedPolicy = async (
    busyKey: string,
    save: (overrides: SecurityPolicyOverrides) => Promise<SecurityPolicies>,
    overrides: SecurityPolicyOverrides,
  ) => {
    if (policyBusy) return;
    setPolicyBusy(busyKey);
    setPolicyError('');
    try {
      const res = await save(overrides);
      setPolicies(res);
    } catch (e) {
      setPolicyError(e instanceof ApiError ? e.message : '保存安全策略失败');
    } finally {
      setPolicyBusy(null);
    }
  };

  const saveScopedSshPolicy = async (
    busyKey: string,
    save: (overrides: SecurityPolicyOverrides & { ssh_mode?: SecurityPolicyMode | null }) => Promise<SecurityPolicies>,
    overrides: SecurityPolicyOverrides,
    mode: SecurityPolicyMode | null,
  ) => {
    if (policyBusy) return;
    setPolicyBusy(busyKey);
    setPolicyError('');
    try {
      const res = await save({ ...overrides, ssh_mode: mode });
      setPolicies(res);
    } catch (e) {
      setPolicyError(e instanceof ApiError ? e.message : '保存 SSH 接管策略失败');
    } finally {
      setPolicyBusy(null);
    }
  };

  const jumpHosts = hosts.filter((h) => h.is_jump);
  const localNetworks = net?.local_networks ?? [];

  const toggleHostProbe = async (enabled: boolean) => {
    if (probeBusy) return;
    setProbeBusy(true);
    setProbeError('');
    try {
      const res = await api.saveHostProbeSettings({ enabled });
      setProbeSettings(res);
      toast({
        kind: 'success',
        title: res.active ? '已开启后台主机扫描' : '已关闭后台主机扫描',
        message: res.active
          ? `单线程顺序扫描，每 ${formatTtl(res.interval_seconds)} 执行一轮`
          : res.disabled_by_cli
            ? '启动参数已禁用后台扫描'
            : '仅保留手动「检测连接」',
      });
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      setProbeError(e instanceof ApiError ? e.message : '保存主机扫描设置失败');
    } finally {
      setProbeBusy(false);
    }
  };

  const saveNetwork = async () => {
    if (netBusy) return;
    setNetBusy(true);
    setNetError('');
    try {
      const res = await api.saveNetworkSettings({
        global_jump_host_id: globalJumpId ? Number(globalJumpId) : null,
        skip_proxy_for_local_network: skipProxy,
        use_system_proxy: useSystemProxy,
      });
      setNet(res);
      setGlobalJumpId(res.global_jump_host_id != null ? String(res.global_jump_host_id) : '');
      setSkipProxy(res.skip_proxy_for_local_network);
      setUseSystemProxy(res.use_system_proxy);
      toast({ kind: 'success', title: '网络设置已保存', message: '全局跳板机与内网跳过代理设置已生效' });
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      setNetError(e instanceof ApiError ? e.message : '保存网络设置失败');
    } finally {
      setNetBusy(false);
    }
  };

  const toggleTakeover = async (enabled: boolean) => {
    if (takeoverBusy) return;
    setTakeoverBusy(true);
    setTakeoverError('');
    setTakeoverWarnings([]);
    try {
      if (enabled) {
        const res = await api.enableSshTakeover();
        setTakeover(res.status);
        setTakeoverWarnings(res.warnings ?? []);
        toast({
          kind: 'success',
          title: '已启用系统 ssh 接管',
          message: `已清理 ${res.removed_paths?.length ?? 0} 个导出私钥文件并改写 ssh config；首次在新终端会话使用某主机时需弹窗确认`,
        });
      } else {
        const res = await api.disableSshTakeover();
        setTakeover(res.status);
        setTakeoverWarnings(res.warnings ?? []);
        toast({
          kind: 'info',
          title: '已停用系统 ssh 接管',
          message: '已移除 Keybox 写入的 ssh config 指令、本地监听与 shell 接管入口',
        });
      }
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      setTakeoverError(e instanceof ApiError ? e.message : '保存系统 ssh 接管设置失败');
    } finally {
      setTakeoverBusy(false);
    }
  };

  return (
    <div className="page-stack">
      <div className="page-actions">
        <div className="page-actions-info">
          <strong>设置</strong>
          <span className="page-actions-sub">本机数据导入与安全偏好</span>
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title"><Upload size={17} /> 本机数据导入</h2>
            <div className="card-sub">
              远程主机与 Kubernetes 页面仅在还没有对应数据时直接显示导入引导；已有数据后，本机导入选项集中在这里。
            </div>
          </div>
        </div>
        <div className="card-body settings-import-grid">
          <section className="settings-import-card">
            <div className="settings-import-head">
              <span className="settings-import-icon"><FolderOpen size={18} /></span>
              <div>
                <h3>SSH 本机数据（~/.ssh）</h3>
                <div className="settings-path mono" title={sshDir}>{sshDir}</div>
              </div>
            </div>
            <p>
              扫描本机 SSH 配置或密钥目录，将已有主机与私钥导入保险库。当前已有 {keyCount} 把密钥、{hostCount} 台主机。
            </p>
            <div className="settings-import-actions">
              <button type="button" className="btn btn-primary" onClick={onOpenHostImport}>
                <Server size={15} /> 从 ~/.ssh 导入主机
              </button>
              <button type="button" className="btn btn-secondary" onClick={onOpenSshImport}>
                <KeyRound size={15} /> 导入 ~/.ssh 密钥
              </button>
            </div>
          </section>

          <section className="settings-import-card">
            <div className="settings-import-head">
              <span className="settings-import-icon"><Boxes size={18} /></span>
              <div>
                <h3>Kubernetes 本机数据（~/.kube）</h3>
                <div className="settings-path mono" title={kubeDir}>{kubeDir}</div>
              </div>
            </div>
            <p>
              扫描本机 .kube 目录中的 kubeconfig，导入后每个文件按当前上下文生成一个集群入口卡片，原始文件保持不变。
            </p>
            <div className="settings-import-actions">
              <button type="button" className="btn btn-primary" onClick={onOpenKubeImport}>
                <Upload size={15} /> 从 .kube 导入 kubeconfig
              </button>
            </div>
          </section>
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title"><SquareTerminal size={17} /> 系统 ssh 接管</h2>
            <div className="card-sub">
              让系统 ssh 命令使用 Keybox 保险库中的密钥与密码认证：ssh config 只保留主机路由与 Keybox agent 路径，不保存任何密钥或密码；私钥与密码仅在内存中解密、使用后立即销毁。
            </div>
          </div>
        </div>
        <div className="card-body form-sections">
          {takeoverError && <Alert kind="error">{takeoverError}</Alert>}
          {takeoverWarnings.length > 0 && (
            <Alert kind="warning">
              部分配置或文件未能处理：{takeoverWarnings.join('；')}
            </Alert>
          )}
          {netLoading ? (
            <div className="inline-hint"><Spinner size={14} /> 正在读取系统 ssh 接管状态…</div>
          ) : takeover ? (
            <>
              <Toggle
                checked={takeover.enabled}
                onChange={(checked) => void toggleTakeover(checked)}
                disabled={takeoverBusy}
                label="接管系统 ssh 命令"
                description={
                  takeover.enabled
                    ? '已启用：密钥认证由 Keybox 本地 ssh-agent socket 完成签名；密码认证由 askpass 助手按需获取。首次接管某主机时需在 Keybox 弹窗确认，之后在同一终端会话内自动放行。'
                    : '启用后将清理 Keybox 已导出的私钥文件及 ~/.ssh/config 中的 IdentityFile，并为全部主机写入仅含非敏感路由的 Host 配置。'
                }
              />
              {takeover.enabled && (
                <>
                  <Alert kind="info">
                    已清理导出的私钥文件与 IdentityFile；ssh config 中不再保存密钥或密码信息。密钥认证无需修改 PATH（系统 ssh 直接读取 IdentityAgent）；密码认证需新开终端使 shell PATH 接管生效。
                  </Alert>
                  <div className="settings-network-local">
                    <div className="field-label">接管运行信息</div>
                    <div className="inline-hint mono" style={{ overflowWrap: 'anywhere' }}>Socket 目录：{takeover.socket_dir}</div>
                    <div className="inline-hint mono" style={{ overflowWrap: 'anywhere' }}>Askpass：{takeover.askpass_socket}</div>
                    <div className="inline-hint mono" style={{ overflowWrap: 'anywhere' }}>命令包装：{takeover.shim_path}</div>
                    <div className="inline-hint">
                      {takeover.shell_integration_installed
                        ? 'Shell 入口已安装：新开终端后 ssh 命令会自动经过包装脚本（用于密码认证的 askpass 接管）。'
                        : 'Shell 入口尚未安装，密码认证的 ssh 包装脚本可能不可用。'}
                    </div>
                  </div>
                </>
              )}
            </>
          ) : null}
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title"><Waypoints size={17} /> 网络与全局跳板机</h2>
            <div className="card-sub">使用系统代理连接需要经代理访问的外部 / 公司内网主机（SSH 与探测统一生效）；自定义多个代理可在「代理设置」页管理；可设置默认跳板机，并按本机当前 IP 判断同一内网设备直接连接。</div>
          </div>
        </div>
        <div className="card-body form-sections">
          {netError && <Alert kind="error">{netError}</Alert>}
          {netLoading ? (
            <div className="inline-hint"><Spinner size={14} /> 正在读取网络设置…</div>
          ) : (
            <>
              <div className="field">
                <label className="field-label" htmlFor="global-jump-host">全局跳板机（可选）</label>
                <select
                  id="global-jump-host"
                  className="select"
                  value={globalJumpId}
                  onChange={(e) => setGlobalJumpId(e.target.value)}
                  disabled={netBusy}
                >
                  <option value="">不使用全局跳板机</option>
                  {jumpHosts.map((h) => (
                    <option key={h.id} value={h.id}>
                      {h.name} · {h.username}@{h.hostname}:{h.port}
                    </option>
                  ))}
                </select>
                <div className="hint">
                  {jumpHosts.length === 0
                    ? '还没有设为跳板机角色的主机；请先在远程主机编辑中开启「将这台主机设为跳板机」。'
                    : '仅对未单独配置「经跳板机连接」的主机生效；单独配置了跳板机的主机优先使用自己的设置。'}
                </div>
              </div>
              <Toggle
                checked={useSystemProxy}
                onChange={setUseSystemProxy}
                disabled={netBusy}
                label="使用系统代理连接外部 / 公司内网"
                description="读取 macOS 系统设置中的 SOCKS5 / HTTP 代理；内建 SSH、SFTP/SCP、端口映射与经代理访问的主机探测都会走该代理由代理侧解析域名。"
              />
              <div className="settings-network-local">
                <div className="field-label"><Wifi size={13} /> 当前系统代理</div>
                {net?.system_proxy?.detected ? (
                  <div className="settings-network-chips">
                    <span className="settings-network-chip" title={`${net.system_proxy.type} ${net.system_proxy.host}:${net.system_proxy.port}`}>
                      {net.system_proxy.type.toUpperCase()} · {net.system_proxy.host}:{net.system_proxy.port}
                    </span>
                  </div>
                ) : (
                  <div className="inline-hint">未检测到系统 SOCKS / HTTP 代理；外部目标将直连。</div>
                )}
              </div>
              <Toggle
                checked={skipProxy}
                onChange={setSkipProxy}
                disabled={netBusy}
                label="内网设备跳过代理"
                description="开启后根据本机当前 IP 与目标地址判断是否在同一内网网段：同一内网的设备直接连接，不经过系统代理或全局跳板机；显式配置了跳板机或代理的主机不受影响。"
              />
              <div className="settings-network-local">
                <div className="field-label"><Wifi size={13} /> 当前本机网络（用于同内网判断）</div>
                {localNetworks.length > 0 ? (
                  <div className="settings-network-chips">
                    {localNetworks.map((item) => (
                      <span key={`${item.interface}-${item.address}`} className="settings-network-chip" title={`${item.interface} · ${item.address} / ${item.netmask}`}>
                        {item.interface || 'net'} · {item.cidr}
                      </span>
                    ))}
                  </div>
                ) : (
                  <div className="inline-hint">未检测到可用的本机 IPv4 地址；同内网判断不会跳过代理。</div>
                )}
              </div>
              <div className="settings-network-actions">
                <button type="button" className="btn btn-primary" onClick={() => void saveNetwork()} disabled={netBusy || netLoading}>
                  {netBusy ? <Spinner size={15} /> : <Save size={15} />}
                  {netBusy ? '正在保存…' : '保存网络设置'}
                </button>
              </div>
            </>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title"><Activity size={17} /> 主机在线状态扫描</h2>
            <div className="card-sub">后台定时扫描主机列表中的全部主机及全部地址，使用 ICMP Ping 更新在线 / 离线状态（不建立 SSH 连接、不登录）；单线程顺序扫描，默认每 5 分钟一轮，避免网络风暴。</div>
          </div>
        </div>
        <div className="card-body form-sections">
          {probeError && <Alert kind="error">{probeError}</Alert>}
          {netLoading ? (
            <div className="inline-hint"><Spinner size={14} /> 正在读取主机扫描设置…</div>
          ) : probeSettings ? (
            <>
              <Toggle
                checked={probeSettings.active}
                onChange={(checked) => void toggleHostProbe(checked)}
                disabled={probeBusy || probeSettings.disabled_by_cli}
                label="开启后台定时扫描"
                description={
                  probeSettings.disabled_by_cli
                    ? '启动参数 --probe-interval 0 已禁用后台扫描。'
                    : `当前间隔：每 ${formatTtl(Math.max(1, probeSettings.interval_seconds))} 执行一轮（单线程顺序探测全部主机地址）；关闭后仅保留手动「检测连接」。`
                }
              />
              <div className="inline-hint">
                <Activity size={14} />
                扫描仅发送 ICMP Ping 探测包，不建立 SSH 连接、不发送登录凭据，也不会更新历史连接；可在「远程主机」页随时手动点击单台主机的检测按钮。
              </div>
            </>
          ) : null}
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title">
              <ShieldCheck size={17} /> 安全策略
              <HelpTip>
                MCP 授权按目标设备匹配安全策略：设备覆盖分组，分组覆盖全局；未设置覆盖的级别自动向上继承。
                <br />
                无风险（只读）、低风险（非破坏性写入）、高风险（数据破坏 / 服务中断 / 启动注入 / 后台长期任务）均可选择：
                允许（直接自动放行）、禁止（直接拒绝）、审批（进入现有审批弹窗与自动授权周期）。
                <br />
                kubectl、list_* 等无目标主机命令使用全局策略。
                <br />
                无风险、低风险、高风险全部设为「禁止」的主机不会出现在 MCP list_hosts 中，但仍在主机管理界面显示。
                <br />
                SSH 接管策略用于系统 ssh 命令接管：允许 = 直接使用保险库凭据不弹窗；禁止 = 拒绝签名与密码获取；审批 = 每个终端会话首次使用时弹窗确认，之后本终端会话自动放行。
              </HelpTip>
            </h2>
            <div className="card-sub">设备覆盖分组，分组覆盖全局；每个风险等级与 SSH 接管均可选择允许、禁止或审批。</div>
          </div>
        </div>
        <div className="card-body form-sections">
          {policyError && <Alert kind="error">{policyError}</Alert>}
          {policyLoading ? (
            <div className="inline-hint"><Spinner size={14} /> 正在读取安全策略…</div>
          ) : policies ? (
            <>
              <section className="policy-section">
                <div className="policy-section-head">
                  <div>
                    <h3>全局默认</h3>
                    <span>分组、设备未覆盖时生效</span>
                  </div>
                </div>
                <div className="policy-global-levels">
                  {SECURITY_LEVELS.map((level) => (
                    <div key={level} className="policy-level-row">
                      <span className={cx('policy-risk-label', `risk-${level}`)}>{securityRiskLabel(level)}</span>
                      <div className="policy-mode-tabs" role="group" aria-label={`全局${securityRiskLabel(level)}模式`}>
                        {SECURITY_MODES.map((mode) => (
                          <button
                            key={mode}
                            type="button"
                            className={cx('policy-mode-btn', `mode-${mode}`, policies.global[level] === mode && 'is-active')}
                            disabled={policyBusy === 'global'}
                            onClick={() => void saveGlobalPolicy(level, mode)}
                          >
                            {securityModeLabel(mode)}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                  <div className="policy-level-row policy-level-row-ssh">
                    <span className="policy-risk-label risk-ssh">SSH 接管</span>
                    <div className="policy-mode-tabs" role="group" aria-label="全局 SSH 接管模式">
                      {SECURITY_MODES.map((mode) => (
                        <button
                          key={mode}
                          type="button"
                          className={cx('policy-mode-btn', `mode-${mode}`, policies.ssh_global === mode && 'is-active')}
                          disabled={policyBusy === 'global-ssh'}
                          onClick={() => void saveGlobalSshPolicy(mode)}
                        >
                          {securityModeLabel(mode)}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              </section>

              <section className="policy-section">
                <div className="policy-section-head">
                  <div>
                    <h3>分组策略</h3>
                    <span>覆盖全局；未选择「继承」的级别优先生效</span>
                  </div>
                  <span className="policy-count">{policies.groups.length} 个分组</span>
                </div>
                {policies.groups.length === 0 ? (
                  <div className="inline-hint">暂无分组，可在「远程主机」页面创建并分配主机。</div>
                ) : (
                  <div className="policy-scope-list">
                    {policies.groups.map((group) => (
                      <SecurityPolicyOverrideRow
                        key={group.id}
                        name={group.name}
                        sub={`${group.host_count} 台主机`}
                        overrides={group.overrides}
                        effective={group.effective}
                        sshOverride={group.ssh_override}
                        sshEffective={group.ssh_effective}
                        busy={policyBusy === `group-${group.id}`}
                        onSave={(next) =>
                          saveScopedPolicy(`group-${group.id}`, (o) => api.saveGroupSecurityPolicy(group.id, o), next)
                        }
                        onSaveSsh={(mode) =>
                          saveScopedSshPolicy(
                            `group-${group.id}`,
                            (o) => api.saveGroupSecurityPolicy(group.id, o),
                            group.overrides,
                            mode,
                          )
                        }
                      />
                    ))}
                  </div>
                )}
              </section>

              <section className="policy-section">
                <div className="policy-section-head">
                  <div>
                    <h3>设备策略</h3>
                    <span>覆盖分组与全局；未设置项向上继承</span>
                  </div>
                  <span className="policy-count">{policies.devices.length} 台设备</span>
                </div>
                {policies.devices.length === 0 ? (
                  <div className="inline-hint">暂无远程主机设备。</div>
                ) : (
                  <div className="policy-scope-list policy-device-list">
                    {policies.devices.map((device) => (
                      <SecurityPolicyOverrideRow
                        key={device.id}
                        name={device.name}
                        sub={device.group_name ? `分组：${device.group_name}` : '未分组'}
                        overrides={device.overrides}
                        effective={device.effective}
                        sshOverride={device.ssh_override}
                        sshEffective={device.ssh_effective}
                        busy={policyBusy === `host-${device.id}`}
                        onSave={(next) =>
                          saveScopedPolicy(`host-${device.id}`, (o) => api.saveHostSecurityPolicy(device.id, o), next)
                        }
                        onSaveSsh={(mode) =>
                          saveScopedSshPolicy(
                            `host-${device.id}`,
                            (o) => api.saveHostSecurityPolicy(device.id, o),
                            device.overrides,
                            mode,
                          )
                        }
                      />
                    ))}
                  </div>
                )}
              </section>
            </>
          ) : null}
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title"><ShieldCheck size={17} /> 界面与安全</h2>
            <div className="card-sub">自动锁定与主密码。</div>
          </div>
        </div>
        <div className="card-body settings-action-list">
          <button type="button" className="settings-action-row" onClick={onOpenAutoLock}>
            <span className="settings-action-icon"><Timer size={17} /></span>
            <span className="settings-action-text">
              <strong>自动锁定主界面</strong>
              <span>设置无操作后自动锁定主界面；已授权的 MCP 调用与自动审批保持运行，需人工确认的新授权需解锁后处理。</span>
            </span>
            <span className="settings-action-go">打开</span>
          </button>
          <button type="button" className="settings-action-row" onClick={onOpenMasterPassword}>
            <span className="settings-action-icon"><KeySquare size={17} /></span>
            <span className="settings-action-text">
              <strong>修改主密码</strong>
              <span>重新派生保险库密钥并重新加密全部已保存数据。</span>
            </span>
            <span className="settings-action-go">打开</span>
          </button>
        </div>
      </div>

      <AiConfigPanel />
    </div>
  );
}
