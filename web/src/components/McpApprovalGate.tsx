import { useCallback, useEffect, useRef, useState } from 'react';
import { Clock, Plug, ShieldAlert, ShieldCheck, TriangleAlert } from 'lucide-react';
import { api, ApiError } from '../api';
import type { McpAuthRequest } from '../types';
import { HelpTip, Modal, Segmented, Spinner, useToast } from './ui';
import { McpCommandList, McpRiskPanel, McpRiskTag, mcpTtlOptions } from './McpCommands';
import { AiReviewPanel, AiReviewTag } from './AiReviewPanel';
import { formatTtl } from '../lib/format';

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

interface Props {
  unlocked: boolean;
  onChanged?: () => void;
  onPendingChange?: (count: number) => void;
}

// Global watcher: polls pending MCP authorization requests while the vault is unlocked
// and presents an in-app approval popup for each request (explicit command list + requested duration).
export function McpApprovalGate({ unlocked, onChanged, onPendingChange }: Props) {
  const toast = useToast();
  const [requests, setRequests] = useState<McpAuthRequest[]>([]);
  const [dismissedIds, setDismissedIds] = useState<Set<string>>(new Set());
  const [ttl, setTtl] = useState('3600');
  const [autoApprove, setAutoApprove] = useState(false);
  const [autoLowRisk, setAutoLowRisk] = useState(true);
  const [autoHighRisk, setAutoHighRisk] = useState(false);
  const [autoTtl, setAutoTtl] = useState('3600');
  const [busy, setBusy] = useState<'approve' | 'deny' | null>(null);
  const [syncingQueue, setSyncingQueue] = useState(false);
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  const reqIdRef = useRef<string | null>(null);
  const busyRef = useRef(busy);
  busyRef.current = busy;
  // Requests already acted on locally: stale poll responses must never resurrect the closed popup.
  const handledRef = useRef<Set<string>>(new Set());
  const requestsRef = useRef<McpAuthRequest[]>([]);
  const pendingNotifyRef = useRef(onPendingChange);
  pendingNotifyRef.current = onPendingChange;

  const applyRequests = useCallback((list: McpAuthRequest[]) => {
    requestsRef.current = list;
    setRequests(list);
    pendingNotifyRef.current?.(list.length);
  }, []);

  const poll = useCallback(async (force = false) => {
    if (!unlocked) return;
    if (!force && busyRef.current) return;
    try {
      const res = await api.listMcpRequests();
      applyRequests(res.requests.filter((r) => !handledRef.current.has(r.id)));
    } catch {
      /* vault may be locking; next poll reconciles */
    }
  }, [unlocked, applyRequests]);

  useEffect(() => {
    if (!unlocked) {
      handledRef.current.clear();
      setDismissedIds(new Set());
      applyRequests([]);
      return;
    }
    void poll();
    const id = window.setInterval(() => {
      void poll();
    }, 1000);
    return () => window.clearInterval(id);
  }, [unlocked, poll, applyRequests]);

  useEffect(() => {
    const onExternalChange = () => {
      void poll();
    };
    window.addEventListener('keybox:mcp-changed', onExternalChange);
    return () => window.removeEventListener('keybox:mcp-changed', onExternalChange);
  }, [poll]);

  useEffect(() => {
    if (!unlocked) return;
    const id = window.setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000);
    return () => window.clearInterval(id);
  }, [unlocked]);

  useEffect(() => {
    return () => pendingNotifyRef.current?.(0);
  }, []);

  const visibleRequests = requests.filter((r) => !dismissedIds.has(r.id));
  // While an approval/denial is syncing, keep the remaining queue in memory but do not advance the popup
  // until the latest server pending list (after re-evaluating same-fingerprint auto rules) is fetched.
  const current = syncingQueue ? null : visibleRequests[0] ?? null;
  const currentId = current?.id ?? null;
  const requested = current?.duration_seconds ?? 3600;

  useEffect(() => {
    if (currentId && reqIdRef.current !== currentId) {
      reqIdRef.current = currentId;
      const reqDuration = Number.isInteger(requested) && requested >= 60 && requested <= 7 * 86400 ? requested : 3600;
      setTtl(String(reqDuration));
      setAutoApprove(false);
      setAutoLowRisk(true);
      setAutoHighRisk(false);
      setAutoTtl('3600');
    }
    if (!currentId) reqIdRef.current = null;
  }, [currentId, requested]);

  const closeImmediately = (id: string) => {
    handledRef.current.add(id);
    if (handledRef.current.size > 200) handledRef.current.clear();
    handledRef.current.add(id);
    // Keep other queued requests; they are re-filtered against the latest server state after this action.
    applyRequests(requestsRef.current.filter((r) => r.id !== id));
  };

  // Closing the popup (X / Esc / overlay) only dismisses the popup; pending requests stay available on the MCP page.
  const dismissPopup = () => {
    const ids = requestsRef.current.map((r) => r.id);
    if (ids.length === 0) return;
    setDismissedIds((prev) => {
      const next = new Set(prev);
      for (const id of ids) next.add(id);
      return next;
    });
    window.dispatchEvent(new Event('keybox:mcp-changed'));
    toast({
      kind: 'info',
      title: '已收起授权窗口，请求仍待处理',
      message: '可在「MCP 接口」页面的待处理授权请求中继续允许或拒绝',
    });
  };

  const approve = async () => {
    if (!current || busy) return;
    const target = current;
    const ttlSeconds = Number(ttl);
    busyRef.current = 'approve';
    setBusy('approve');
    setSyncingQueue(true);
    // Close only the current popup; keep the remaining queue until the latest server state is fetched.
    closeImmediately(target.id);
    try {
      const res = await api.approveMcpRequest(target.id, {
        ttl_seconds: ttlSeconds,
        ...(autoApprove
          ? {
              auto_approve: true,
              auto_approve_seconds: Number(autoTtl),
              auto_approve_allow_low_risk: autoLowRisk,
              auto_approve_allow_high_risk: autoHighRisk,
            }
          : {}),
      });
      const count = res.grant.commands?.length ?? target.commands.length;
      const autoNote = res.auto_rule
        ? `；已在 ${formatTtl(res.auto_rule.expires_at - res.auto_rule.created_at)} 内按审批等级自动授权同一请求者同设备的后续申请（无风险只读=始终自动批准，低风险=${autoLowRisk ? '自动批准' : '人工'}，高风险=${autoHighRisk ? '自动批准' : '人工'}）`
        : '';
      const queuedNote = res.auto_approved_queued ? `；同指纹排队请求按最新规则自动批准 ${res.auto_approved_queued} 条` : '';
      toast({
        kind: 'success',
        title: '已授权 MCP 客户端',
        message: `${res.grant.client_name} 获批 ${count} 条命令，令牌有效期 ${formatTtl(ttlSeconds)}${autoNote}${queuedNote}`,
      });
      onChanged?.();
      window.dispatchEvent(new Event('keybox:mcp-changed'));
      await poll(true);
    } catch (e) {
      handledRef.current.delete(target.id);
      toast({ kind: 'error', title: '授权失败', message: errorText(e, '请重试') });
      window.dispatchEvent(new Event('keybox:mcp-changed'));
      await poll(true);
    } finally {
      busyRef.current = null;
      setSyncingQueue(false);
      setBusy(null);
    }
  };

  const deny = async () => {
    if (!current || busy) return;
    const target = current;
    busyRef.current = 'deny';
    setBusy('deny');
    setSyncingQueue(true);
    closeImmediately(target.id);
    try {
      await api.denyMcpRequest(target.id);
      toast({ kind: 'info', title: '已拒绝 MCP 授权请求', message: `${target.client_name} 未获得任何访问权限` });
      onChanged?.();
      window.dispatchEvent(new Event('keybox:mcp-changed'));
      await poll(true);
    } catch (e) {
      handledRef.current.delete(target.id);
      toast({ kind: 'error', title: '拒绝失败', message: errorText(e, '请重试') });
      window.dispatchEvent(new Event('keybox:mcp-changed'));
      await poll(true);
    } finally {
      busyRef.current = null;
      setSyncingQueue(false);
      setBusy(null);
    }
  };

  if (!unlocked || !current) return null;

  const remaining = Math.max(0, current.expires_at - now);
  const remainingText = remaining >= 60 ? `${Math.floor(remaining / 60)} 分 ${remaining % 60} 秒` : `${remaining} 秒`;
  const commands = current.commands ?? [];
  const extraPending = visibleRequests.length - 1;
  const ttlOptions = mcpTtlOptions(current.duration_seconds);
  const risk = current.risk;
  const hasRisk = risk?.level === 'high' || risk?.level === 'low';
  const passwordSensitive = commands.some((c) => c.tool === 'get_password');
  const riskLabel = risk?.level === 'high' ? '高风险' : '低风险';
  const riskSwitchOn = risk?.level === 'high' ? autoHighRisk : autoLowRisk;
  const deviceScopeLabels = Array.from(
    new Set(
      commands
        .map((c) => {
          if (c.tool === 'ssh_exec' && c.host_id != null) {
            return `SSH 主机 #${c.host_id}${c.host_name ? `（${c.host_name}）` : ''}`;
          }
          if (c.tool === 'kubectl' && c.config_id != null) {
            return `Kube #${c.config_id}${c.config_name ? `（${c.config_name}）` : ''}`;
          }
          return '';
        })
        .filter(Boolean),
    ),
  );

  return (
    <Modal
      open
      title="MCP 客户端请求访问"
      subtitle="有外部 Agent 正在请求通过 Keybox 执行下列命令，请逐项核对命令列表与授权时长后决定是否允许。"
      icon={<Plug size={20} />}
      width={620}
      dismissible={!busy}
      onClose={dismissPopup}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={() => void deny()} disabled={busy !== null}>
            {busy === 'deny' && <Spinner size={15} />}
            <ShieldAlert size={15} /> 拒绝
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void approve()} disabled={busy !== null}>
            {busy === 'approve' ? <Spinner size={15} /> : <ShieldCheck size={15} />}
            {busy === 'approve' ? '正在授权…' : '允许授权'}
          </button>
        </>
      }
    >
      <div className="mcp-approval">
        <div className="mcp-approval-client">
          <div className="mcp-approval-client-avatar">
            <Plug size={18} />
          </div>
          <div className="mcp-approval-client-text">
            <div className="mcp-approval-client-name">
              {current.client_name}
              {current.client_version && <span className="mcp-approval-client-ver">v{current.client_version}</span>}
              <McpRiskTag level={risk?.level} title={risk?.summary} />
              <AiReviewTag review={current.ai_review} />
            </div>
            {current.message && <div className="mcp-approval-client-msg">{current.message}</div>}
            <div className="mcp-approval-expire">
              <Clock size={12} /> 请求授权时长 <strong>{formatTtl(current.duration_seconds)}</strong>（批准后开始计时） · 请在 {remainingText} 内处理
            </div>
          </div>
        </div>

        {extraPending > 0 && (
          <div className="mcp-approval-queue">另有 {extraPending} 个待处理的授权请求，将在当前请求处理完后依次弹出。</div>
        )}

        <McpRiskPanel risk={risk} />
        <AiReviewPanel review={current.ai_review} />

        <div className="mcp-approval-section-label">请求命令列表（{commands.length} 条）</div>
        <div className="mcp-approval-commands">
          <McpCommandList commands={commands} riskReasons={risk?.reasons} />
        </div>

        <div className="mcp-approval-section-label">批准后的授权有效期（客户端请求 {formatTtl(current.duration_seconds)}）</div>
        <Segmented ariaLabel="授权有效期" value={ttl} onChange={setTtl} options={ttlOptions} />

        {passwordSensitive ? (
          <div className="mcp-auto-rule-option">
            <ShieldAlert size={15} />
            <span className="mcp-auto-rule-text">
              <strong>密码箱获取需人工确认</strong>
              <span>默认禁止访问；当前条目授权策略为「审批」（或界面锁定时的「允许」）。审批模式不能开启自动授权，请求者身份不落盘、不记录，获取成功后对应授权命令立即失效。</span>
            </span>
          </div>
        ) : (
          <label className="mcp-auto-rule-option">
            <input
              type="checkbox"
              className="check-input"
              checked={autoApprove}
              onChange={(e) => setAutoApprove(e.target.checked)}
              disabled={busy !== null}
            />
            <span className="mcp-auto-rule-text">
              <strong>
                自动授权后续申请（最长 24 小时）
                <HelpTip label="自动授权规则说明">
                  仅对同一指纹且携带同一 <code>auto_approval_key</code> 证明密钥的请求生效，不跨设备。
                  <br />
                  审批等级：无风险（只读）在授权周期内全部自动批准；低风险（非破坏性写入）与高风险（数据破坏、服务中断、启动进程注入、后台长期任务等）分别受下方开关控制。
                  <br />
                  AI 预审核参与风险定级，审核失败暂停自动授权；仅保存不可逆指纹与证明密钥摘要。
                </HelpTip>
              </strong>
            </span>
          </label>
        )}
        {autoApprove && !passwordSensitive && (
          <div className="mcp-auto-rule-window">
            <div className="mcp-approval-section-label">请求者指纹自动授权有效期</div>
            <Segmented
              ariaLabel="自动授权有效期"
              value={autoTtl}
              onChange={setAutoTtl}
              options={[
                { value: '900', label: '15 分钟' },
                { value: '3600', label: '1 小时' },
                { value: '14400', label: '4 小时' },
                { value: '86400', label: '24 小时' },
              ]}
            />
            <div className="mcp-auto-risk-filters">
              <label className="mcp-auto-filter-option">
                <input
                  type="checkbox"
                  className="check-input"
                  checked={autoLowRisk}
                  onChange={(e) => setAutoLowRisk(e.target.checked)}
                  disabled={busy !== null}
                />
                <span>
                  <strong>允许低风险请求自动授权</strong>
                  <em>会写入数据但不破坏系统启动、服务环境或文件状态（如临时目录写入、删除）。</em>
                </span>
              </label>
              <label className="mcp-auto-filter-option">
                <input
                  type="checkbox"
                  className="check-input"
                  checked={autoHighRisk}
                  onChange={(e) => setAutoHighRisk(e.target.checked)}
                  disabled={busy !== null}
                />
                <span>
                  <strong>允许高风险请求自动授权</strong>
                  <em>数据完整性破坏、服务中断、启动进程注入、后台长期任务等；AI 结论参与定级，审核失败仍暂停。</em>
                </span>
              </label>
            </div>
            {hasRisk && (
              <div className="mcp-auto-risk-note" role="alert">
                <TriangleAlert size={13} />
                <span>
                  {riskSwitchOn
                    ? `当前请求包含${riskLabel}操作，且已开启${riskLabel}自动授权开关；同一请求者同设备在有效期内的类似风险申请会自动获批，建议谨慎开启或缩短有效窗口。`
                    : `当前请求包含${riskLabel}操作；${riskLabel}自动授权开关未开启，同一请求者同设备的此类申请将继续弹出授权窗口，由你人工确认。`}
                </span>
              </div>
            )}
            <div className="mcp-auto-filter-summary">
              无风险只读：自动批准 · 低风险：{autoLowRisk ? '自动批准' : '人工'} · 高风险：{autoHighRisk ? '自动批准' : '人工'}
              <HelpTip>
                自动授权仅覆盖同一请求者同设备，设备范围为：{deviceScopeLabels.length > 0 ? deviceScopeLabels.join('、') : '仅元数据工具'}。
                {current.ai_review?.status === 'ok' ? ' AI 预审核参与风险定级。' : ''}
              </HelpTip>
            </div>
          </div>
        )}

        <div className="mcp-approval-safety mcp-approval-safety-compact">
          <span>
            <ShieldCheck size={13} /> 仅可执行上列精确命令
            <HelpTip>
              允许后，Agent 只能执行上列命令列表中的具体命令：SSH 需主机与命令文本一致，kubectl 需配置与参数一致，列表外命令会被拒绝且命令列表不可修改。
              <br />
              授权记录与令牌加密保存并可跨重启复用；锁定保险库或撤销后失效，可在「MCP 接口」页面随时撤销。
              <br />
              关闭弹窗不会拒绝请求，请求会保留在待处理列表。
            </HelpTip>
          </span>
          <span>
            <ShieldCheck size={13} /> 凭据不暴露给 Agent
            <HelpTip>全程不向 Agent 暴露 SSH 私钥、密钥口令、主机密码或 kubeconfig 正文；请求者指纹仅以不可逆摘要用于服务端匹配，原始值不显示、不公开、不落盘。</HelpTip>
          </span>
        </div>
      </div>
    </Modal>
  );
}
