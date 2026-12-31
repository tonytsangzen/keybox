import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CalendarClock,
  Clock,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  ListChecks,
  Plug,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SquareTerminal,
  Trash2,
  TriangleAlert,
  Zap,
} from 'lucide-react';
import { api, ApiError } from '../api';
import type { McpAgentInfo, McpAuthRequest, McpAutoRule, McpGrant, McpInfo } from '../types';
import {
  Alert,
  ConfirmDialog,
  CopyButton,
  EmptyState,
  HelpTip,
  IconButton,
  Segmented,
  Spinner,
  cx,
  useToast,
} from '../components/ui';
import { formatCountdown, formatDateTime, formatTtl, relativeTime } from '../lib/format';
import { McpCommandList, McpRiskPanel, McpRiskTag, mcpTtlOptions } from '../components/McpCommands';
import { AiReviewPanel, AiReviewTag } from '../components/AiReviewPanel';

interface Props {
  now: number;
  onRefresh?: () => Promise<void>;
}

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

function formatDeviceScope(scope?: string[]): string {
  if (!scope || scope.length === 0) return '仅元数据工具';
  return scope
    .map((key) => {
      if (key.startsWith('ssh:')) return `SSH 主机 #${key.slice(4)}`;
      if (key.startsWith('kube:')) return `Kube #${key.slice(5)}`;
      return key;
    })
    .join('、');
}

function maskToken(token: string): string {
  if (token.length <= 14) return '••••••••';
  return `${token.slice(0, 9)}••••••••••${token.slice(-4)}`;
}

const TOOL_DOCS: { name: string; scope: 'ssh' | 'kubernetes' | 'password'; desc: string }[] = [
  { name: 'list_hosts', scope: 'ssh', desc: '列出已登记的远程主机连接元数据（可按 standard / kubernetes 过滤），不包含密钥、密码或指纹；三层授权策略全部为禁止的主机会从结果中隐藏；需在授权命令列表中包含本工具。' },
  { name: 'ssh_exec', scope: 'ssh', desc: '使用 Keybox 托管凭据在多级跳板链主机上执行非交互命令；仅允许执行授权命令列表中明确列出的主机 + 命令文本。' },
  { name: 'scp_upload', scope: 'ssh', desc: '通过 SCP 将本机单个普通文件上传到远程主机绝对路径（支持多级跳板链）；本地符号链接与目录会被拒绝，上传前经 SFTP 创建远端父目录；仅允许执行授权命令列表中明确列出的主机 + 本机路径 + 远程路径，不返回任何凭据。' },
  { name: 'scp_download', scope: 'ssh', desc: '通过 SCP 将远程主机单个文件下载到本机绝对路径（支持多级跳板链）；拒绝写入本机符号链接或目录目标，覆盖已有普通文件；仅允许执行授权命令列表中明确列出的主机 + 远程路径 + 本机路径，不返回任何凭据。' },
  { name: 'port_forward', scope: 'ssh', desc: '建立持久 SSH 本地端口映射（仅监听 127.0.0.1），支持多级跳板链；映射持久化，网络中断、应用重启后自动恢复；创建者请求者指纹会记录在映射上，仅允许授权列表中明确列出的映射。' },
  { name: 'port_forward_delete', scope: 'ssh', desc: '删除指定的持久 SSH 本地端口映射并停止隧道；只有创建该映射的同一请求者指纹（创建者）才能删除，其他客户端或未记录创建者的映射会被拒绝。' },
  { name: 'list_kube_configs', scope: 'kubernetes', desc: '列出保险库中的 kubeconfig 摘要（上下文、集群数量等），不返回正文或凭据；需在授权命令列表中包含本工具。' },
  { name: 'kubectl', scope: 'kubernetes', desc: '指定 kubeconfig 在本机执行 kubectl；仅允许授权命令列表中列出的配置 + 参数，临时 kubeconfig 执行后立即删除，禁止凭据覆盖参数与 config view。' },
  { name: 'get_password', scope: 'password', desc: '获取密码箱指定条目的明文密码。每个密码条目有独立授权策略（默认禁止，可选审批或允许）；审批模式必须人工审批且不能被自动授权规则放行，允许模式可直接放行；请求者身份不落盘，成功获取后对应授权命令立即失效（即用即消），获取请求与次数会记录用于评估密码安全等级。' },
];

function scopeBadge(scope: string): string {
  return scope === 'ssh' ? 'SSH' : scope === 'kubernetes' ? 'K8s' : '密码';
}

export function McpPage({ now, onRefresh }: Props) {
  const toast = useToast();
  const [info, setInfo] = useState<McpInfo | null>(null);
  const [grants, setGrants] = useState<McpGrant[]>([]);
  const [pending, setPending] = useState<McpAuthRequest[]>([]);
  const [autoRules, setAutoRules] = useState<McpAutoRule[]>([]);
  const [agents, setAgents] = useState<McpAgentInfo[]>([]);
  const [agentBusy, setAgentBusy] = useState<string | null>(null);
  const [revokingRule, setRevokingRule] = useState<McpAutoRule | null>(null);
  const [ruleRevokeBusy, setRuleRevokeBusy] = useState(false);
  const [pendingTtl, setPendingTtl] = useState<Record<string, string>>({});
  const [pendingBusy, setPendingBusy] = useState<string | null>(null);
  const [pendingAuto, setPendingAuto] = useState<Record<string, boolean>>({});
  const [pendingAutoTtl, setPendingAutoTtl] = useState<Record<string, string>>({});
  const [pendingAutoLow, setPendingAutoLow] = useState<Record<string, boolean>>({});
  const [pendingAutoHigh, setPendingAutoHigh] = useState<Record<string, boolean>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [revoking, setRevoking] = useState<McpGrant | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [extendTarget, setExtendTarget] = useState<
    { kind: 'grant'; grant: McpGrant } | { kind: 'rule'; rule: McpAutoRule } | null
  >(null);
  const [extendValue, setExtendValue] = useState('3600');
  const [extendBusy, setExtendBusy] = useState(false);

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const [i, g, p, ar, ag] = await Promise.all([
        api.mcpInfo(),
        api.listMcpGrants(),
        api.listMcpRequests(),
        api.listMcpAutoRules(),
        api.listMcpAgents().catch(() => ({ endpoint: '', agents: [] as McpAgentInfo[] })),
      ]);
      setInfo(i);
      setGrants(g.grants);
      setPending(p.requests);
      setAutoRules(ar.rules);
      setAgents(ag.agents);
      setPendingTtl((prev) => {
        const next: Record<string, string> = {};
        for (const req of p.requests) {
          next[req.id] = prev[req.id] ?? String(req.duration_seconds || 3600);
        }
        return next;
      });
      setError('');
    } catch (e) {
      if (!silent) setError(errorText(e, '无法读取 MCP 状态'));
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    const id = window.setInterval(() => {
      void load(true);
    }, 3000);
    return () => window.clearInterval(id);
  }, [load]);

  useEffect(() => {
    const onExternalChange = () => {
      void load(true);
    };
    window.addEventListener('keybox:mcp-changed', onExternalChange);
    return () => window.removeEventListener('keybox:mcp-changed', onExternalChange);
  }, [load]);

  const endpoint = info?.endpoint || '';
  const authRequestUrl = info?.auth_request_url || '';
  const authStatusUrl = info?.auth_status_url || '';

  const clientSnippet = useMemo(() => {
    if (!endpoint) return '';
    return JSON.stringify(
      {
        mcpServers: {
          keybox: {
            type: 'http',
            url: endpoint,
          },
        },
      },
      null,
      2,
    );
  }, [endpoint]);

  const curlSnippet = useMemo(() => {
    if (!endpoint || !authRequestUrl) return '';
    return [
      '# 1) 发起授权请求（Keybox 窗口会弹出授权确认）',
      `curl -s -X POST '${authRequestUrl}' \\`,
      "  -H 'Content-Type: application/json' \\",
      `  -d '{"client_name":"my-agent","client_version":"1.0","fingerprint":"my-agent-fingerprint-001","auto_approval_key":"<客户端生成的32字节以上随机密钥>","commands":[{"tool":"list_hosts"},{"tool":"ssh_exec","host_id":1,"command":"uptime"},{"tool":"kubectl","config":"config","args":["get","pods","-A"]}],"duration_seconds":1800}'`,
      '',
      '# 2) 轮询授权状态，approved 后返回 token',
      `curl -s '${authStatusUrl}?request_id=<request_id>&poll_secret=<poll_secret>'`,
      '',
      '# 3) 携带 Bearer token 调用 MCP（initialize / tools/list / tools/call）',
      `curl -s -X POST '${endpoint}' \\`,
      "  -H 'Authorization: Bearer <token>' \\",
      "  -H 'Content-Type: application/json' \\",
      `  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`,
    ].join('\n');
  }, [endpoint, authRequestUrl, authStatusUrl]);

  const approvePending = async (req: McpAuthRequest) => {
    if (pendingBusy) return;
    const ttlSeconds = Number(pendingTtl[req.id] ?? (req.duration_seconds || 3600));
    const autoApprove = !req.commands.some((c) => c.tool === 'get_password') && (pendingAuto[req.id] ?? false);
    const autoRuleTtl = Number(pendingAutoTtl[req.id] ?? '3600');
    const autoLowRisk = pendingAutoLow[req.id] ?? true;
    const autoHighRisk = pendingAutoHigh[req.id] ?? false;
    setPendingBusy(req.id);
    setPending((prev) => prev.filter((r) => r.id !== req.id));
    try {
      const res = await api.approveMcpRequest(req.id, {
        ttl_seconds: ttlSeconds,
        ...(autoApprove
          ? {
              auto_approve: true,
              auto_approve_seconds: autoRuleTtl,
              auto_approve_allow_low_risk: autoLowRisk,
              auto_approve_allow_high_risk: autoHighRisk,
            }
          : {}),
      });
      const count = res.grant.commands?.length ?? req.commands.length;
      const autoNote = res.auto_rule
        ? `；已开启同请求者同设备自动授权 ${formatTtl(res.auto_rule.expires_at - res.auto_rule.created_at)}（无风险只读=始终自动批准，低风险=${autoLowRisk ? '自动批准' : '人工'}，高风险=${autoHighRisk ? '自动批准' : '人工'}）`
        : '';
      toast({
        kind: 'success',
        title: '已授权 MCP 客户端',
        message: `${res.grant.client_name} 获批 ${count} 条命令，令牌有效期 ${formatTtl(ttlSeconds)}${autoNote}`,
      });
      window.dispatchEvent(new Event('keybox:mcp-changed'));
      await load(true);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      toast({ kind: 'error', title: '授权失败', message: errorText(e, '请稍后重试') });
      window.dispatchEvent(new Event('keybox:mcp-changed'));
      await load(true);
    } finally {
      setPendingBusy(null);
    }
  };

  const denyPending = async (req: McpAuthRequest) => {
    if (pendingBusy) return;
    setPendingBusy(req.id);
    setPending((prev) => prev.filter((r) => r.id !== req.id));
    try {
      await api.denyMcpRequest(req.id);
      toast({ kind: 'info', title: '已拒绝 MCP 授权请求', message: `${req.client_name} 未获得任何访问权限` });
      window.dispatchEvent(new Event('keybox:mcp-changed'));
      await load(true);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      toast({ kind: 'error', title: '拒绝失败', message: errorText(e, '请稍后重试') });
      window.dispatchEvent(new Event('keybox:mcp-changed'));
      await load(true);
    } finally {
      setPendingBusy(null);
    }
  };

  const confirmRevokeRule = async () => {
    if (!revokingRule || ruleRevokeBusy) return;
    setRuleRevokeBusy(true);
    try {
      await api.revokeMcpAutoRule(revokingRule.id);
      toast({
        kind: 'success',
        title: '已撤销同来源自动授权规则',
        message: `${revokingRule.client_name}${revokingRule.client_version ? ` v${revokingRule.client_version}` : ''} 的后续申请将重新弹窗确认`,
      });
      setRevokingRule(null);
      window.dispatchEvent(new Event('keybox:mcp-changed'));
      await load(true);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      toast({ kind: 'error', title: '撤销规则失败', message: errorText(e, '请稍后重试') });
    } finally {
      setRuleRevokeBusy(false);
    }
  };

  const injectAgentConfig = async (agent: McpAgentInfo) => {
    if (agentBusy) return;
    setAgentBusy(agent.id);
    try {
      const res = await api.injectMcpAgent(agent.id);
      const result = res.results[0];
      toast({
        kind: 'success',
        title: 'Agent 配置已注入',
        message: result?.changed ? `${agent.name}：${result.config_path}` : `${agent.name} 已包含最新 Keybox 配置`,
      });
      await load(true);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      toast({ kind: 'error', title: '注入配置失败', message: errorText(e, '无法写入 Agent 配置') });
    } finally {
      setAgentBusy(null);
    }
  };

  const injectDetectedAgents = async () => {
    if (agentBusy) return;
    setAgentBusy('all');
    try {
      const res = await api.injectMcpDetected();
      const failed = res.results.filter((r) => !r.ok);
      if (res.total === 0) {
        toast({ kind: 'info', title: '未检测到可注入 Agent', message: '可对下方任意 Agent 单独点击注入以创建配置' });
      } else if (failed.length > 0) {
        toast({ kind: 'warning', title: '部分 Agent 注入失败', message: `${res.injected}/${res.total} 个成功：${failed[0].name} ${failed[0].message ?? ''}` });
      } else {
        toast({ kind: 'success', title: '已注入主流 Agent', message: `${res.injected} 个已检测 Agent 已写入 Keybox MCP 配置` });
      }
      await load(true);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      toast({ kind: 'error', title: '批量注入失败', message: errorText(e, '请稍后重试') });
    } finally {
      setAgentBusy(null);
    }
  };

  const extendOptions =
    extendTarget?.kind === 'rule'
      ? [
          { value: '3600', label: '1 小时' },
          { value: '21600', label: '6 小时' },
          { value: '43200', label: '12 小时' },
          { value: '86400', label: '24 小时' },
        ]
      : [
          { value: '3600', label: '1 小时' },
          { value: '21600', label: '6 小时' },
          { value: '86400', label: '1 天' },
          { value: '259200', label: '3 天' },
        ];

  const openExtendGrant = (g: McpGrant) => {
    setExtendTarget({ kind: 'grant', grant: g });
    setExtendValue('3600');
  };

  const openExtendRule = (rule: McpAutoRule) => {
    setExtendTarget({ kind: 'rule', rule });
    setExtendValue('3600');
  };

  const confirmExtend = async () => {
    if (!extendTarget || extendBusy) return;
    setExtendBusy(true);
    try {
      const seconds = Number(extendValue);
      if (extendTarget.kind === 'grant') {
        const res = await api.extendMcpGrant(extendTarget.grant.id, { extend_seconds: seconds });
        setGrants((prev) => prev.map((g) => (g.id === res.grant.id ? res.grant : g)));
        toast({
          kind: 'success',
          title: '已延长 MCP 授权时效',
          message: `${res.grant.client_name} · 新到期时间 ${formatDateTime(res.grant.expires_at)}`,
        });
      } else {
        const res = await api.extendMcpAutoRule(extendTarget.rule.id, { extend_seconds: seconds });
        setAutoRules((prev) => prev.map((r) => (r.id === res.rule.id ? res.rule : r)));
        toast({
          kind: 'success',
          title: '已延长自动授权时效',
          message: `${res.rule.client_name}${res.rule.client_version ? ` v${res.rule.client_version}` : ''} · 新到期时间 ${formatDateTime(res.rule.expires_at)}`,
        });
      }
      setExtendTarget(null);
      window.dispatchEvent(new Event('keybox:mcp-changed'));
      await load(true);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      toast({ kind: 'error', title: '延长时效失败', message: errorText(e, '请稍后重试') });
    } finally {
      setExtendBusy(false);
    }
  };

  const confirmRevoke = async () => {
    if (!revoking || revokeBusy) return;
    setRevokeBusy(true);
    try {
      await api.revokeMcpGrant(revoking.id);
      toast({ kind: 'success', title: '已撤销 MCP 授权', message: `${revoking.client_name} 的令牌已立即失效` });
      setRevoking(null);
      await load(true);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      toast({ kind: 'error', title: '撤销失败', message: errorText(e, '请稍后重试') });
    } finally {
      setRevokeBusy(false);
    }
  };

  return (
    <div className="page-stack">
      <div className="card pf-intro mcp-intro">
        <span className="pf-intro-icon">
          <Plug size={18} />
        </span>
        <div>
          <strong>
            面向 Agent 的受控操作接口
            <HelpTip label="MCP 接口说明" className="help-tip-inline">
              Agent 使用本机 <code>{endpoint || 'http://127.0.0.1:&lt;port&gt;/mcp'}</code> 的临时令牌访问 MCP。
              <br />
              授权请求必须携带 <code>commands</code>、<code>duration_seconds</code> 与 <code>fingerprint</code>；自动授权还要求客户端证明密钥 <code>auto_approval_key</code>，服务端只保存摘要。
              <br />
              Agent 只能执行已批准命令，不会接触密钥、密码或 kubeconfig 正文。
            </HelpTip>
          </strong>
          <p>MCP · Streamable HTTP · 仅本机回环</p>
        </div>
      </div>

      {error && <Alert kind="error">{error}</Alert>}

      <div className="mcp-grid">
        <section className="card mcp-card">
          <div className="mcp-card-head">
            <span className="mcp-card-icon">
              <Plug size={16} />
            </span>
            <div>
              <h3>
                接入信息
                <HelpTip>
                  固定端口默认 17321，可用 <code>--mcp-port</code> 或 <code>KEYBOX_MCP_PORT</code> 修改，仅监听 127.0.0.1。
                  <br />
                  授权记录与令牌加密持久化；锁定保险库、撤销或退出后按规则失效。
                </HelpTip>
              </h3>
              <div className="mcp-card-sub">本机回环端点</div>
            </div>
          </div>
          {loading && !info ? (
            <div className="kube-empty-line">
              <Spinner size={15} /> 正在读取 MCP 接口状态…
            </div>
          ) : (
            <div className="mcp-kv-list">
              <div className="mcp-kv">
                <span className="mcp-kv-label">MCP 端点</span>
                <div className="mcp-kv-value">
                  <code className="mcp-code">{endpoint || '—'}</code>
                  {endpoint && <CopyButton text={endpoint} title="复制 MCP 端点" toastText="已复制 MCP 端点" />}
                </div>
              </div>
              <div className="mcp-kv">
                <span className="mcp-kv-label">发起授权请求</span>
                <div className="mcp-kv-value">
                  <code className="mcp-code">POST {authRequestUrl || '—'}</code>
                  {authRequestUrl && <CopyButton text={authRequestUrl} title="复制授权请求地址" toastText="已复制授权请求地址" />}
                </div>
              </div>
              <div className="mcp-kv">
                <span className="mcp-kv-label">轮询授权状态</span>
                <div className="mcp-kv-value">
                  <code className="mcp-code">GET {authStatusUrl || '—'}?request_id=…&amp;poll_secret=…</code>
                </div>
              </div>
              <div className="mcp-kv">
                <span className="mcp-kv-label">认证方式</span>
                <div className="mcp-kv-value">
                  <code className="mcp-code">Authorization: Bearer &lt;token&gt;</code>
                  <HelpTip label="兼容的认证请求头">也兼容 <code>Mcp-Session-Id</code> / <code>X-Keybox-Mcp-Token</code> 请求头。</HelpTip>
                </div>
              </div>
            </div>
          )}
        </section>

        <section className="card mcp-card">
          <div className="mcp-card-head">
            <span className="mcp-card-icon">
              <SquareTerminal size={16} />
            </span>
            <div>
              <h3>
                Agent 接入示例
                <HelpTip>
                  先发起授权请求并轮询状态；待处理请求需在授权弹窗或下方列表中人工允许。
                  <br />
                  批准后使用返回的 Bearer token 调用 MCP。自动授权需要同一证明密钥和已批准命令。
                </HelpTip>
              </h3>
              <div className="mcp-card-sub">客户端配置</div>
            </div>
          </div>
          <div className="mcp-snippet">
            <pre>{clientSnippet || '—'}</pre>
            {clientSnippet && <CopyButton text={clientSnippet} label="复制配置" title="复制 MCP 客户端配置" toastText="已复制 MCP 客户端配置" />}
          </div>
          <div className="mcp-card-sub mcp-sub-gap">命令行示例</div>
          <div className="mcp-snippet">
            <pre>{curlSnippet || '—'}</pre>
            {curlSnippet && <CopyButton text={curlSnippet} label="复制命令" title="复制 curl 示例" toastText="已复制 curl 示例" />}
          </div>
        </section>
      </div>

      <section className="card mcp-card mcp-agent-card">
        <div className="mcp-card-head">
          <span className="mcp-card-icon">
            <Download size={16} />
          </span>
          <div>
            <h3>
              注入主流 Agent
              <HelpTip>
                将 Keybox MCP 端点合并写入本机 Agent 配置，保留其他服务器；仅在点击后写入，并保留原文件权限。
              </HelpTip>
            </h3>
            <div className="mcp-card-sub">写入本机 Agent 配置</div>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void injectDetectedAgents()}
            disabled={agentBusy !== null || !agents.some((a) => a.injectable && a.detected)}
          >
            {agentBusy === 'all' ? <Spinner size={14} /> : <Download size={14} />} 注入已检测 Agent
          </button>
        </div>
        <div className="mcp-agent-grid">
          {agents.map((agent) => (
            <div key={agent.id} className={cx('mcp-agent-item', agent.configured && 'is-configured')}>
              <div className="mcp-agent-head">
                <strong>{agent.name}</strong>
                {agent.configured ? (
                  <span className="mcp-agent-status is-ok">已配置</span>
                ) : agent.detected ? (
                  <span className="mcp-agent-status is-detected">已检测</span>
                ) : (
                  <span className="mcp-agent-status">未检测</span>
                )}
              </div>
              <div className="mcp-agent-path mono" title={agent.config_path}>{agent.config_path}</div>
              <div className="mcp-agent-desc">{agent.description}</div>
              {agent.status_error && <div className="mcp-agent-error">{agent.status_error}</div>}
              <div className="mcp-agent-actions">
                {agent.injectable ? (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void injectAgentConfig(agent)}
                    disabled={agentBusy !== null}
                  >
                    {agentBusy === agent.id ? <Spinner size={14} /> : <Download size={14} />}
                    {agentBusy === agent.id ? '写入中…' : agent.configured ? '更新配置' : agent.detected ? '注入配置' : '写入配置'}
                  </button>
                ) : (
                  <CopyButton text={endpoint} label="复制端点" title="复制 MCP 端点" toastText="已复制 MCP 端点" />
                )}
              </div>
            </div>
          ))}
          {agents.length === 0 && <div className="kube-empty-line">未读取到 Agent 配置列表</div>}
        </div>
      </section>

      <section className="card mcp-card">
        <div className="mcp-card-head">
          <span className="mcp-card-icon">
            <ListChecks size={16} />
          </span>
          <div>
            <h3>
              可用工具与权限范围
              <HelpTip>
                <code>tools/list</code> 只返回已授权命令涉及的 MCP 工具；令牌只能调用已批准命令列表中的具体命令，列表外的调用返回 <code>-32004</code>。
              </HelpTip>
            </h3>
            <div className="mcp-card-sub">
              <code>tools/list</code> 仅返回已授权工具
            </div>
          </div>
        </div>
        <div className="mcp-tool-grid">
          {TOOL_DOCS.map((t) => (
            <div key={t.name} className="mcp-tool">
              <div className="mcp-tool-head">
                <code>{t.name}</code>
                <HelpTip label={`${t.name} 工具说明`}>{t.desc}</HelpTip>
                <span className={cx('mcp-scope-tag', `mcp-scope-tag-${t.scope}`)}>{scopeBadge(t.scope)}</span>
              </div>
            </div>
          ))}
        </div>
        <div className="mcp-safety-row">
          <span>
            <ShieldCheck size={13} /> 不返回密钥与凭据
            <HelpTip>工具结果不返回私钥、密钥口令、主机密码、kubeconfig 正文或 MCP 令牌以外的凭据；密码箱获取需单独人工审批，返回的是所选条目明文密码且对应授权命令立即失效。</HelpTip>
          </span>
          <span>
            <TriangleAlert size={13} /> 操作写入审计（仅元数据）
            <HelpTip>所有授权、拒绝、撤销与工具调用均写入活动日志；仅记录客户端、命令条数、结果与耗时等元数据，不记录命令文本或令牌。</HelpTip>
          </span>
        </div>
      </section>

      <section className="card mcp-card mcp-pending-card">
        <div className="mcp-card-head">
          <span className="mcp-card-icon">
            <ShieldAlert size={16} />
          </span>
          <div>
            <h3>
              待处理授权请求
              <HelpTip>请核对客户端、命令列表、风险提示与 AI 预审核结论。待处理请求 180 秒后过期，最多同时保留 8 个；关闭弹窗不会拒绝请求。</HelpTip>
            </h3>
            <div className="mcp-card-sub">
              {pending.length > 0 ? `${pending.length} 个请求等待授权` : '暂无待处理请求'}
            </div>
          </div>
          {pending.length > 0 && <span className="mcp-pending-count">{pending.length}</span>}
        </div>
        {pending.length === 0 ? (
          <div className="mcp-pending-empty">
            <ShieldCheck size={14} /> 暂无待处理请求
          </div>
        ) : (
          <div className="mcp-pending-list">
            {pending.map((req) => {
              const remaining = Math.max(0, req.expires_at - now);
              const ttlValue = pendingTtl[req.id] ?? String(req.duration_seconds || 3600);
              const opts = mcpTtlOptions(req.duration_seconds || 3600);
              const busy = pendingBusy === req.id;
              const risk = req.risk;
              const passwordSensitive = req.commands.some((c) => c.tool === 'get_password');
              const autoApprove = !passwordSensitive && (pendingAuto[req.id] ?? false);
              const autoRuleTtl = pendingAutoTtl[req.id] ?? '3600';
              const autoLowRisk = pendingAutoLow[req.id] ?? true;
              const autoHighRisk = pendingAutoHigh[req.id] ?? false;
              return (
                <article
                  key={req.id}
                  className={cx('mcp-pending-item', risk?.level === 'high' && 'mcp-pending-item-risk-high')}
                  data-pending-id={req.id}
                  data-risk-level={risk?.level}
                >
                  <div className="mcp-pending-head">
                    <div className="mcp-pending-title">
                      <strong>{req.client_name}</strong>
                      {req.client_version && <span className="mcp-grant-ver">v{req.client_version}</span>}
                      <McpRiskTag level={risk?.level} title={risk?.summary} />
                      <AiReviewTag review={req.ai_review} />
                    </div>
                    <span className="mcp-pending-expire">
                      <Clock size={12} /> 剩余 <strong className="mono">{formatCountdown(remaining)}</strong> · 请求时长{' '}
                      {formatTtl(req.duration_seconds)}
                    </span>
                  </div>
                  {req.message && <div className="mcp-pending-msg">{req.message}</div>}
                  <McpRiskPanel risk={risk} compact />
                  <AiReviewPanel review={req.ai_review} compact />
                  <div className="mcp-grant-commands">
                    <div className="mcp-grant-commands-label">请求命令列表（{req.commands.length} 条）</div>
                    <McpCommandList commands={req.commands} compact riskReasons={risk?.reasons} />
                  </div>
                  {passwordSensitive ? (
                    <div className="mcp-auto-rule-note" role="alert">
                      <TriangleAlert size={13} />
                      <span>密码箱获取需人工确认：审批模式不能开启自动授权，请求者身份不落盘，成功获取后对应授权命令立即失效。</span>
                    </div>
                  ) : (
                    <details className="mcp-pending-auto">
                      <summary>
                        <Zap size={12} /> 指纹自动授权规则（可选）
                      </summary>
                      <div className="mcp-pending-auto-body">
                        <label className="mcp-pending-auto-check">
                          <input
                            type="checkbox"
                            className="check-input"
                            checked={autoApprove}
                            onChange={(e) => setPendingAuto((prev) => ({ ...prev, [req.id]: e.target.checked }))}
                            disabled={busy}
                          />
                          <span>自动授权后续申请（最长 24 小时）</span>
                          <HelpTip label="自动授权规则说明">
                            仅对同一指纹且持有本次 <code>auto_approval_key</code> 证明密钥的请求生效，不跨设备。
                            <br />
                            无风险只读在授权周期内全部自动批准；低风险（非破坏性写入）与高风险（数据破坏、服务中断、启动进程注入、后台长期任务等）分别受开关控制。
                            <br />
                            AI 结论参与风险定级，审核失败暂停自动授权。
                          </HelpTip>
                        </label>
                        {autoApprove && (
                          <div className="mcp-pending-auto-row">
                            <label>
                              <span>规则有效期</span>
                              <select
                                className="input input-sm"
                                value={autoRuleTtl}
                                onChange={(e) => setPendingAutoTtl((prev) => ({ ...prev, [req.id]: e.target.value }))}
                                disabled={busy}
                                aria-label={`${req.client_name} 自动授权规则有效期`}
                              >
                                <option value="900">15 分钟</option>
                                <option value="3600">1 小时</option>
                                <option value="14400">4 小时</option>
                                <option value="86400">24 小时</option>
                              </select>
                            </label>
                            <label className="mcp-pending-auto-switch">
                              <input
                                type="checkbox"
                                checked={autoLowRisk}
                                onChange={(e) => setPendingAutoLow((prev) => ({ ...prev, [req.id]: e.target.checked }))}
                                disabled={busy}
                              />
                              低风险
                            </label>
                            <label className="mcp-pending-auto-switch">
                              <input
                                type="checkbox"
                                checked={autoHighRisk}
                                onChange={(e) => setPendingAutoHigh((prev) => ({ ...prev, [req.id]: e.target.checked }))}
                                disabled={busy}
                              />
                              高风险
                            </label>
                          </div>
                        )}
                      </div>
                    </details>
                  )}
                  <div className="mcp-pending-actions">
                    <label className="mcp-pending-ttl">
                      <span>授权有效期</span>
                      <select
                        className="input"
                        value={ttlValue}
                        onChange={(e) => setPendingTtl((prev) => ({ ...prev, [req.id]: e.target.value }))}
                        disabled={busy}
                        aria-label={`${req.client_name} 授权有效期`}
                      >
                        {opts.map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </select>
                    </label>
                    <div className="mcp-pending-buttons">
                      <button type="button" className="btn btn-secondary btn-sm" onClick={() => void denyPending(req)} disabled={busy}>
                        {busy ? <Spinner size={14} /> : <ShieldAlert size={14} />} 拒绝
                      </button>
                      <button type="button" className="btn btn-primary btn-sm" onClick={() => void approvePending(req)} disabled={busy}>
                        {busy ? <Spinner size={14} /> : <ShieldCheck size={14} />} 允许授权
                      </button>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      <section className="card mcp-card mcp-auto-rule-card">
        <div className="mcp-card-head">
          <span className="mcp-card-icon">
            <Zap size={16} />
          </span>
          <div>
            <h3>
              自动授权规则
              <HelpTip>
                自动批准同指纹、持同一 <code>auto_approval_key</code> 证明密钥且同设备的请求：无风险只读在授权周期内全部自动批准，低风险与高风险按开关控制，并参与 AI 预审核。
                <br />
                最长 24 小时；不自动跨设备。
              </HelpTip>
            </h3>
            <div className="mcp-card-sub">
              {autoRules.length > 0 ? `${autoRules.length} 条生效中` : '暂无自动授权规则'}
            </div>
          </div>
          {autoRules.length > 0 && <span className="mcp-pending-count">{autoRules.length}</span>}
        </div>
        {autoRules.length === 0 ? (
          <div className="mcp-pending-empty">
            <ShieldCheck size={14} /> 暂无自动授权规则
          </div>
        ) : (
          <div className="mcp-pending-list">
            {autoRules.map((rule) => {
              const remaining = Math.max(0, rule.expires_at - now);
              return (
                <article key={rule.id} className="mcp-auto-rule-item" data-auto-rule-id={rule.id}>
                  <div className="mcp-pending-head">
                    <div className="mcp-pending-title">
                      <strong>{rule.client_name}</strong>
                      {rule.client_version && <span className="mcp-grant-ver">v{rule.client_version}</span>}
                      <span className="mcp-auto-tag">自动授权</span>
                      <span className="mcp-auto-filter-tag">无风险只读：自动批准</span>
                      <span className="mcp-auto-filter-tag">低风险：{rule.allow_low_risk !== false ? '自动批准' : '人工'}</span>
                      <span className="mcp-auto-filter-tag">高风险：{rule.allow_high_risk ? '自动批准' : '人工'}</span>
                    </div>
                    <span className="mcp-pending-expire">
                      <Clock size={12} /> 剩余 <strong className="mono">{formatCountdown(remaining)}</strong> · 到期{' '}
                      {formatDateTime(rule.expires_at)}
                    </span>
                  </div>
                  <div className="mcp-pending-actions">
                    <span className="mcp-auto-rule-note">
                      设备：{formatDeviceScope(rule.device_scope)}
                      <HelpTip>
                        仅覆盖同一请求者同设备并校验客户端证明密钥；无风险只读始终自动批准，低风险 / 高风险按开关决定，AI 结论参与决策，审核失败暂停自动授权。
                      </HelpTip>
                    </span>
                    <div className="mcp-pending-buttons">
                      <button type="button" className="btn btn-secondary btn-sm" onClick={() => openExtendRule(rule)} disabled={ruleRevokeBusy || extendBusy}>
                        <CalendarClock size={14} /> 延长时效
                      </button>
                      <button type="button" className="btn btn-secondary btn-sm" onClick={() => setRevokingRule(rule)} disabled={ruleRevokeBusy}>
                        <Trash2 size={14} /> 撤销规则
                      </button>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      <section className="card mcp-card">
        <div className="mcp-card-head">
          <span className="mcp-card-icon">
            <KeyRound size={16} />
          </span>
          <div>
            <h3>
              当前有效授权
              <HelpTip>Agent 发起授权并获准后会生成令牌；令牌与授权记录加密保存，锁定保险库、退出或撤销后失效。</HelpTip>
            </h3>
            <div className="mcp-card-sub">
              {grants.length > 0 ? `${grants.length} 个有效令牌` : '暂无有效授权'}
            </div>
          </div>
          <button
            type="button"
            className="icon-btn mcp-card-refresh"
            title="刷新 MCP 授权状态"
            aria-label="刷新 MCP 授权状态"
            onClick={() => void load()}
          >
            <RefreshCw size={15} />
          </button>
        </div>
        {grants.length === 0 ? (
          <EmptyState
            compact
            icon={<Plug size={22} />}
            title="暂无 MCP 授权"
            description="等待 Agent 发起授权请求"
          />
        ) : (
          <div className="mcp-grant-list">
            {grants.map((g) => {
              const remaining = Math.max(0, g.expires_at - now);
              const isRevealed = Boolean(revealed[g.id]);
              return (
                <div key={g.id} className="mcp-grant">
                  <div className="mcp-grant-main">
                    <div className="mcp-grant-title">
                      <strong>{g.client_name}</strong>
                      {g.client_version && <span className="mcp-grant-ver">v{g.client_version}</span>}
                      {g.auto_approved && <span className="mcp-auto-tag">自动授权</span>}
                      <McpRiskTag level={g.risk?.level} title={g.risk?.summary} />
                      <AiReviewTag review={g.ai_review} />
                      {g.scopes.map((s) => (
                        <span key={s} className={cx('mcp-scope-tag', `mcp-scope-tag-${s}`)}>
                          {scopeBadge(s)}
                        </span>
                      ))}
                    </div>
                    <div className="mcp-grant-meta">
                      <span>
                        <Clock size={12} /> 到期剩余 <strong className="mono">{formatCountdown(remaining)}</strong>
                      </span>
                      <span title={formatDateTime(g.expires_at)}>到期时间 {formatDateTime(g.expires_at)}</span>
                      <span>
                        {g.last_used_at ? `最近使用 ${relativeTime(g.last_used_at, now)}` : '尚未使用'}
                      </span>
                    </div>
                    <McpRiskPanel risk={g.risk} compact />
                    <AiReviewPanel review={g.ai_review} compact />
                    <div className="mcp-grant-commands">
                      <div className="mcp-grant-commands-label">
                        已授权命令（{(g.commands ?? []).length} 条）· 批准有效期 {formatTtl(g.duration_seconds || Math.max(1, g.expires_at - g.created_at))}
                      </div>
                      <McpCommandList commands={g.commands ?? []} compact riskReasons={g.risk?.reasons} />
                    </div>
                    <div className="mcp-token-row">
                      <code className="mcp-code mcp-token" data-testid="mcp-token">
                        {isRevealed ? g.token : maskToken(g.token)}
                      </code>
                      <IconButton
                        label={isRevealed ? '隐藏令牌' : '显示令牌'}
                        variant="ghost"
                        onClick={() => setRevealed((prev) => ({ ...prev, [g.id]: !prev[g.id] }))}
                      >
                        {isRevealed ? <EyeOff size={15} /> : <Eye size={15} />}
                      </IconButton>
                      <CopyButton text={g.token} title="复制访问令牌" toastText="已复制 MCP 访问令牌" />
                    </div>
                  </div>
                  <div className="mcp-grant-actions">
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => openExtendGrant(g)}
                      disabled={extendBusy}
                    >
                      <CalendarClock size={14} /> 延长时效
                    </button>
                    <button type="button" className="btn btn-secondary btn-sm mcp-revoke-btn" onClick={() => setRevoking(g)}>
                      <Trash2 size={14} /> 撤销
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <div className="page-footnote page-footnote-compact">
        <ShieldCheck size={14} />
        <span>令牌仅可执行已批准命令</span>
        <HelpTip label="MCP 授权与令牌说明">
          授权请求必须携带命令列表、授权时长与请求者指纹，令牌只能执行已批准列表中的具体命令。
          <br />
          令牌与授权记录使用保险库密钥加密保存，可跨重启复用；不会写入活动日志。
          <br />
          锁定保险库或撤销后令牌立即失效；重新授权时让 Agent 不带令牌调用 <code>initialize</code> 或重新发起授权请求。
        </HelpTip>
      </div>

      <ConfirmDialog
        open={extendTarget !== null}
        title={extendTarget?.kind === 'rule' ? '延长自动授权时效' : '延长 MCP 授权时效'}
        icon={<CalendarClock size={19} />}
        message={
          extendTarget ? (
            <div className="mcp-extend-dialog">
              <p>
                {extendTarget.kind === 'grant' ? (
                  <>
                    为 <strong>{extendTarget.grant.client_name}</strong>
                    {extendTarget.grant.client_version ? ` v${extendTarget.grant.client_version}` : ''} 的 MCP 授权在当前到期时间（
                    {formatDateTime(extendTarget.grant.expires_at)}）基础上延长（最长剩余 7 天）。
                  </>
                ) : (
                  <>
                    为 <strong>{extendTarget.rule.client_name}</strong>
                    {extendTarget.rule.client_version ? ` v${extendTarget.rule.client_version}` : ''} 的同指纹自动授权规则在当前到期时间（
                    {formatDateTime(extendTarget.rule.expires_at)}）基础上延长（最长剩余 24 小时）。
                  </>
                )}
              </p>
              <div className="mcp-approval-section-label">延长时长</div>
              <Segmented ariaLabel="延长时长" value={extendValue} onChange={setExtendValue} options={extendOptions} />
            </div>
          ) : null
        }
        confirmLabel={extendBusy ? '正在延长…' : '确认延长'}
        cancelLabel="取消"
        busy={extendBusy}
        onConfirm={() => void confirmExtend()}
        onClose={() => {
          if (!extendBusy) setExtendTarget(null);
        }}
      />

      <ConfirmDialog
        open={revoking !== null}
        title="撤销 MCP 授权"
        icon={<Trash2 size={19} />}
        message={
          revoking ? (
            <span>
              确定撤销 <strong>{revoking.client_name}</strong> 的 MCP 访问授权吗？撤销后其令牌（{(revoking.commands ?? []).length} 条已授权命令）立即失效，正在等待的 Agent 必须重新通过弹窗请求授权。
            </span>
          ) : null
        }
        confirmLabel="撤销授权"
        danger
        busy={revokeBusy}
        onConfirm={() => void confirmRevoke()}
        onClose={() => {
          if (!revokeBusy) setRevoking(null);
        }}
      />

      <ConfirmDialog
        open={revokingRule !== null}
        title="撤销同来源自动授权规则"
        icon={<Trash2 size={19} />}
        message={
          revokingRule ? (
            <span>
              确定撤销对 <strong>{revokingRule.client_name}
              {revokingRule.client_version ? ` v${revokingRule.client_version}` : ''}</strong>{' '}
              的同来源自动授权吗？撤销后该来源的后续授权申请会重新弹出授权窗口；已经发放的令牌不受影响。
            </span>
          ) : null
        }
        confirmLabel="撤销规则"
        danger
        busy={ruleRevokeBusy}
        onConfirm={() => void confirmRevokeRule()}
        onClose={() => {
          if (!ruleRevokeBusy) setRevokingRule(null);
        }}
      />
    </div>
  );
}
