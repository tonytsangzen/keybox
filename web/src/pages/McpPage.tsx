import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Clock,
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
import type { McpAuthRequest, McpAutoRule, McpGrant, McpInfo } from '../types';
import {
  Alert,
  ConfirmDialog,
  CopyButton,
  EmptyState,
  IconButton,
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

function maskToken(token: string): string {
  if (token.length <= 14) return '••••••••';
  return `${token.slice(0, 9)}••••••••••${token.slice(-4)}`;
}

const TOOL_DOCS: { name: string; scope: 'ssh' | 'kubernetes'; desc: string }[] = [
  { name: 'list_hosts', scope: 'ssh', desc: '列出已登记的远程主机连接元数据（可按 standard / kubernetes 过滤），不包含密钥、密码或指纹；需在授权命令列表中包含本工具。' },
  { name: 'ssh_exec', scope: 'ssh', desc: '使用 Keymaker 托管凭据在多级跳板链主机上执行非交互命令；仅允许执行授权命令列表中明确列出的主机 + 命令文本。' },
  { name: 'list_kube_configs', scope: 'kubernetes', desc: '列出保险库中的 kubeconfig 摘要（上下文、集群数量等），不返回正文或凭据；需在授权命令列表中包含本工具。' },
  { name: 'kubectl', scope: 'kubernetes', desc: '指定 kubeconfig 在本机执行 kubectl；仅允许授权命令列表中列出的配置 + 参数，临时 kubeconfig 执行后立即删除，禁止凭据覆盖参数与 config view。' },
];

export function McpPage({ now, onRefresh }: Props) {
  const toast = useToast();
  const [info, setInfo] = useState<McpInfo | null>(null);
  const [grants, setGrants] = useState<McpGrant[]>([]);
  const [pending, setPending] = useState<McpAuthRequest[]>([]);
  const [autoRules, setAutoRules] = useState<McpAutoRule[]>([]);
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

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const [i, g, p, ar] = await Promise.all([
        api.mcpInfo(),
        api.listMcpGrants(),
        api.listMcpRequests(),
        api.listMcpAutoRules(),
      ]);
      setInfo(i);
      setGrants(g.grants);
      setPending(p.requests);
      setAutoRules(ar.rules);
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
    window.addEventListener('keymaker:mcp-changed', onExternalChange);
    return () => window.removeEventListener('keymaker:mcp-changed', onExternalChange);
  }, [load]);

  const endpoint = info?.endpoint || '';
  const authRequestUrl = info?.auth_request_url || '';
  const authStatusUrl = info?.auth_status_url || '';

  const clientSnippet = useMemo(() => {
    if (!endpoint) return '';
    return JSON.stringify(
      {
        mcpServers: {
          keymaker: {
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
      '# 1) 发起授权请求（Keymaker 窗口会弹出授权确认）',
      `curl -s -X POST '${authRequestUrl}' \\`,
      "  -H 'Content-Type: application/json' \\",
      `  -d '{"client_name":"my-agent","client_version":"1.0","fingerprint":"my-agent-fingerprint-001","commands":[{"tool":"list_hosts"},{"tool":"ssh_exec","host_id":1,"command":"uptime"},{"tool":"kubectl","config":"config","args":["get","pods","-A"]}],"duration_seconds":1800}'`,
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
    const autoApprove = pendingAuto[req.id] ?? false;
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
        ? `；已开启同指纹自动授权 ${formatTtl(res.auto_rule.expires_at - res.auto_rule.created_at)}（低风险=${autoLowRisk ? '允许' : '拒绝'}，高风险=${autoHighRisk ? '允许' : '拒绝'}）`
        : '';
      toast({
        kind: 'success',
        title: '已授权 MCP 客户端',
        message: `${res.grant.client_name} 获批 ${count} 条命令，令牌有效期 ${formatTtl(ttlSeconds)}${autoNote}`,
      });
      window.dispatchEvent(new Event('keymaker:mcp-changed'));
      await load(true);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      toast({ kind: 'error', title: '授权失败', message: errorText(e, '请稍后重试') });
      window.dispatchEvent(new Event('keymaker:mcp-changed'));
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
      window.dispatchEvent(new Event('keymaker:mcp-changed'));
      await load(true);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      toast({ kind: 'error', title: '拒绝失败', message: errorText(e, '请稍后重试') });
      window.dispatchEvent(new Event('keymaker:mcp-changed'));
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
      window.dispatchEvent(new Event('keymaker:mcp-changed'));
      await load(true);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      toast({ kind: 'error', title: '撤销规则失败', message: errorText(e, '请稍后重试') });
    } finally {
      setRuleRevokeBusy(false);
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
          <strong>面向 Agent 的受控操作接口（MCP · Streamable HTTP）</strong>
          <p>
            Agent 使用本机 <code>{endpoint || 'http://127.0.0.1:&lt;port&gt;/mcp'}</code> 的临时令牌访问 MCP。授权请求必须提供命令列表（<code>commands</code>）、授权时长（<code>duration_seconds</code>）与请求者指纹（<code>fingerprint</code>）；指纹仅保存不可逆摘要，不显示、不落盘。Agent 只能执行已批准命令，且不会接触密钥、密码或 kubeconfig 正文。
          </p>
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
              <h3>接入信息</h3>
              <div className="mcp-card-sub">固定端口（默认 17321，可用 --mcp-port 或 KEYMAKER_MCP_PORT 修改），仅监听 127.0.0.1；授权记录与令牌加密持久化，锁定保险库或撤销后失效。</div>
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
                  <span className="mcp-kv-hint">也兼容 Mcp-Session-Id / X-Keymaker-Mcp-Token 请求头</span>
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
              <h3>Agent 接入示例</h3>
              <div className="mcp-card-sub">MCP 客户端配置片段：</div>
            </div>
          </div>
          <div className="mcp-snippet">
            <pre>{clientSnippet || '—'}</pre>
            {clientSnippet && <CopyButton text={clientSnippet} label="复制配置" title="复制 MCP 客户端配置" toastText="已复制 MCP 客户端配置" />}
          </div>
          <div className="mcp-card-sub mcp-sub-gap">命令行完整流程（授权弹窗出现后请在弹窗中点击「允许授权」）：</div>
          <div className="mcp-snippet">
            <pre>{curlSnippet || '—'}</pre>
            {curlSnippet && <CopyButton text={curlSnippet} label="复制命令" title="复制 curl 示例" toastText="已复制 curl 示例" />}
          </div>
        </section>
      </div>

      <section className="card mcp-card">
        <div className="mcp-card-head">
          <span className="mcp-card-icon">
            <ListChecks size={16} />
          </span>
          <div>
            <h3>可用工具与权限范围</h3>
            <div className="mcp-card-sub">
              tools/list 只返回已授权命令涉及的 MCP 工具；令牌只能调用已批准命令列表中的具体命令，列表外的调用会返回 <code>-32004</code> 拒绝。
            </div>
          </div>
        </div>
        <div className="mcp-tool-grid">
          {TOOL_DOCS.map((t) => (
            <div key={t.name} className="mcp-tool">
              <div className="mcp-tool-head">
                <code>{t.name}</code>
                <span className={cx('mcp-scope-tag', `mcp-scope-tag-${t.scope}`)}>{t.scope === 'ssh' ? 'SSH' : 'K8s'}</span>
              </div>
              <p>{t.desc}</p>
            </div>
          ))}
        </div>
        <div className="mcp-safety-row">
          <span>
            <ShieldCheck size={13} /> 不返回私钥、密钥口令、主机密码、kubeconfig 正文或令牌以外的凭据
          </span>
          <span>
            <TriangleAlert size={13} /> 所有授权、拒绝、撤销与工具调用均写入活动日志（仅元数据）
          </span>
        </div>
      </section>

      <section className="card mcp-card mcp-pending-card">
        <div className="mcp-card-head">
          <span className="mcp-card-icon">
            <ShieldAlert size={16} />
          </span>
          <div>
            <h3>待处理授权请求</h3>
            <div className="mcp-card-sub">
              {pending.length > 0
                ? `${pending.length} 个请求等待授权；请核对命令、风险提示与 AI 预审核后处理。`
                : '暂无待处理请求；新请求会在应用内弹窗并在此显示。'}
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
              const autoApprove = pendingAuto[req.id] ?? false;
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
                        <span>允许后，在有效期内按请求者指纹自动授权后续申请（最长 24 小时）</span>
                      </label>
                      {autoApprove && (
                        <>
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
                              高风险（含需注意）
                            </label>
                          </div>
                          <div className="mcp-pending-auto-note">
                            按风险过滤器自动批准；启用 AI 时其风险等级参与决策，AI 审核失败则暂停自动授权。
                          </div>
                        </>
                      )}
                    </div>
                  </details>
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
            <h3>请求者指纹自动授权规则</h3>
            <div className="mcp-card-sub">
              {autoRules.length > 0
                ? `${autoRules.length} 条规则生效中（最长 24 小时）：按低风险 / 高风险过滤器与 AI 预审核自动批准同指纹请求，仅保存不可逆指纹摘要。`
                : '暂无自动授权规则；授权时可勾选按请求者指纹自动授权并设置风险过滤器。'}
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
                      <span className="mcp-auto-filter-tag">低风险：{rule.allow_low_risk !== false ? '允许' : '拒绝'}</span>
                      <span className="mcp-auto-filter-tag">高风险：{rule.allow_high_risk ? '允许' : '拒绝'}</span>
                    </div>
                    <span className="mcp-pending-expire">
                      <Clock size={12} /> 剩余 <strong className="mono">{formatCountdown(remaining)}</strong> · 到期{' '}
                      {formatDateTime(rule.expires_at)}
                    </span>
                  </div>
                  <div className="mcp-pending-actions">
                    <span className="mcp-auto-rule-note">过滤：低风险{rule.allow_low_risk !== false ? '允许' : '拒绝'} · 高风险（含需注意）{rule.allow_high_risk ? '允许' : '拒绝'}；启用 AI 时 AI 结论参与决策（审核失败暂停自动授权）；摘要持久化跨重启复用。</span>
                    <div className="mcp-pending-buttons">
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
            <h3>当前有效授权</h3>
            <div className="mcp-card-sub">
              {grants.length > 0 ? `${grants.length} 个 MCP 客户端持有有效令牌，可随时撤销。` : '还没有生效的 MCP 授权。'}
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
            description="当 Agent 调用 MCP initialize 或 POST /mcp/auth/request 时，Keymaker 会弹出授权弹窗，允许后这里会出现对应的令牌与有效期。"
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
                          {s === 'ssh' ? 'SSH' : 'K8s'}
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
                  <button type="button" className="btn btn-secondary btn-sm mcp-revoke-btn" onClick={() => setRevoking(g)}>
                    <Trash2 size={14} /> 撤销
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <div className="page-footnote">
        <ShieldCheck size={14} />
        <span>
          授权请求必须携带明确的命令列表、授权时长与请求者指纹，令牌仅能执行已批准列表中的具体命令；授权记录与令牌使用保险库密钥加密保存在本机数据库，重启后可继续复用，不会写入活动日志。锁定保险库或点击「撤销」后授权失效，Agent 必须重新经过弹窗授权或匹配有效自动授权规则；如需重新授权，请让 Agent 不带令牌调用 initialize（或在 params 中携带 commands、duration_seconds 与 fingerprint）。
        </span>
      </div>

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
