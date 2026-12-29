import { useEffect, useRef, useState } from 'react';
import { Bot, Eraser, PanelRightClose, Send, Settings2, Wrench, X } from 'lucide-react';
import { api, ApiError } from '../api';
import type { AiReviewAssessment, AiToolEvent } from '../types';
import { Alert, ConfirmDialog, Spinner, cx, useToast } from './ui';
import { AiReviewPanel } from './AiReviewPanel';

export interface TerminalAiSession {
  kind: 'ssh' | 'pod';
  hostId?: number;
  clusterId?: number;
  hostName: string;
  hostname: string;
  username: string;
  podClusterName?: string;
  podNamespace?: string;
  podName?: string;
  podContainer?: string;
}

interface Props {
  session: TerminalAiSession;
  connected: boolean;
  collapsed: boolean;
  sendInput: (text: string, execute: boolean) => Promise<boolean>;
  onClose: () => void;
  onToggleCollapsed: () => void;
  onOpenAiSettings: () => void;
}

interface ChatMsg {
  role: 'user' | 'assistant';
  content: string;
  tool_events?: AiToolEvent[];
}

interface Segment {
  type: 'text' | 'code';
  content: string;
  lang?: string;
}

function splitCodeBlocks(content: string): Segment[] {
  const segments: Segment[] = [];
  const re = /```([^\n`]*)\n?([\s\S]*?)```/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) {
    if (m.index > last) segments.push({ type: 'text', content: content.slice(last, m.index) });
    segments.push({ type: 'code', lang: (m[1] || '').trim(), content: m[2].replace(/\s+$/, '') });
    last = re.lastIndex;
  }
  if (last < content.length) segments.push({ type: 'text', content: content.slice(last) });
  return segments.length > 0 ? segments : [{ type: 'text', content }];
}

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

function newApprovalToken(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return `keybox_ai_${Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')}`;
}

function isExecutableLang(lang?: string): boolean {
  if (!lang) return true;
  return /^(bash|sh|shell|zsh|console|shellsession|powershell|ps1|cmd|bat)$/i.test(lang);
}

export function TerminalAiPanel({ session, connected, collapsed, sendInput, onClose, onToggleCollapsed, onOpenAiSettings }: Props) {
  const toast = useToast();
  const [messages, setMessages] = useState<ChatMsg[]>([]);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState('');
  const [reviewBusy, setReviewBusy] = useState<string | null>(null);
  const [lastReview, setLastReview] = useState<AiReviewAssessment | null>(null);
  const [showToolEvents, setShowToolEvents] = useState(false);
  const [pendingExec, setPendingExec] = useState<{ command: string; review: AiReviewAssessment } | null>(null);
  const [pendingToolApproval, setPendingToolApproval] = useState<{
    id: string;
    command: string;
    created_at: number;
    expires_at: number;
  } | null>(null);
  const [toolDecisionBusy, setToolDecisionBusy] = useState(false);
  const approvalTokenRef = useRef<string | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = listRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [messages, sending]);

  const buildContext = (): Record<string, string> => {
    const ctx: Record<string, string> = {};
    if (session.kind === 'pod') {
      ctx.kind = 'pod';
      if (session.podClusterName) ctx.pod_cluster = session.podClusterName;
      if (session.podNamespace) ctx.pod_namespace = session.podNamespace;
      if (session.podName) ctx.pod_name = session.podName;
      if (session.podContainer) ctx.pod_container = session.podContainer;
    } else {
      ctx.kind = 'ssh';
      ctx.host_name = session.hostName;
      if (session.hostname) ctx.hostname = session.hostname;
      if (session.username) ctx.username = session.username;
    }
    return ctx;
  };

  const buildTerminalTool = () => {
    if (!connected) return undefined;
    if (session.kind === 'ssh' && session.hostId != null) {
      return { kind: 'ssh' as const, host_id: session.hostId };
    }
    if (session.kind === 'pod' && session.clusterId != null && session.podNamespace && session.podName) {
      return {
        kind: 'pod' as const,
        cluster_id: session.clusterId,
        namespace: session.podNamespace,
        pod: session.podName,
        ...(session.podContainer ? { container: session.podContainer } : {}),
      };
    }
    return undefined;
  };

  const ask = async () => {
    const text = input.trim();
    if (!text || sending) return;
    const userMsg: ChatMsg = { role: 'user', content: text };
    const history: ChatMsg[] = [...messages, userMsg].slice(-20);
    const displayHistory = [...messages, userMsg].slice(-80);
    setMessages(displayHistory);
    setInput('');
    setError('');
    setSending(true);
    let stopped = false;
    let pollTimer: number | undefined;
    try {
      const terminalTool = buildTerminalTool();
      const approvalToken = terminalTool ? newApprovalToken() : undefined;
      approvalTokenRef.current = approvalToken ?? null;
      if (approvalToken) {
        const poll = async () => {
          if (stopped) return;
          try {
            const status = await api.aiToolApprovalStatus(approvalToken);
            if (!stopped) {
              setPendingToolApproval((prev) =>
                status.pending
                  ? prev?.id === status.pending.id
                    ? prev
                    : status.pending
                  : null,
              );
            }
          } catch {
            /* best effort while the chat request is in flight */
          }
          if (!stopped) pollTimer = window.setTimeout(() => void poll(), 250);
        };
        void poll();
      }
      try {
        const res = await api.aiChat({
          messages: history.map((m) => ({ role: m.role, content: m.content })),
          context: buildContext(),
          ...(terminalTool ? { terminal_tool: terminalTool, tool_approval_token: approvalToken } : {}),
        });
        const assistantMsg: ChatMsg = { role: 'assistant', content: res.reply, tool_events: res.tool_events };
        setMessages([...displayHistory, assistantMsg].slice(-80));
      } finally {
        stopped = true;
        if (pollTimer !== undefined) window.clearTimeout(pollTimer);
        approvalTokenRef.current = null;
        setPendingToolApproval(null);
        setToolDecisionBusy(false);
      }
    } catch (e) {
      setError(errorText(e, 'AI 助手请求失败'));
    } finally {
      setSending(false);
    }
  };

  const decideToolApproval = async (approve: boolean) => {
    const pending = pendingToolApproval;
    const token = approvalTokenRef.current;
    if (!pending || !token || toolDecisionBusy) return;
    setToolDecisionBusy(true);
    try {
      await api.aiDecideToolApproval(token, pending.id, approve ? 'approve' : 'deny');
      setPendingToolApproval((prev) => (prev?.id === pending.id ? null : prev));
    } catch (e) {
      toast({
        kind: 'error',
        title: '无法提交命令确认',
        message: errorText(e, '待确认命令可能已超时或取消'),
      });
    } finally {
      setToolDecisionBusy(false);
    }
  };

  const insertCommand = async (command: string) => {
    if (!command.trim()) return;
    const ok = await sendInput(command, false);
    if (ok) {
      toast({ kind: 'info', title: '已插入终端', message: '命令已写入当前标签页（未执行），可在终端中继续编辑后按回车' });
    }
  };

  const executeCommand = async (command: string) => {
    if (!command.trim() || reviewBusy) return;
    if (!connected) {
      toast({ kind: 'warning', title: '会话未连接', message: '请先连接终端后再执行命令' });
      return;
    }
    setReviewBusy(command);
    setError('');
    try {
      const review = await api.aiReview({ kind: 'terminal', command, context: buildContext() });
      if (review.status === 'skipped' || (review.status === 'ok' && review.verdict === 'allow')) {
        const ok = await sendInput(command, true);
        if (ok) setLastReview(review);
      } else {
        setPendingExec({ command, review });
      }
    } catch (e) {
      setPendingExec({
        command,
        review: {
          status: 'error',
          verdict: 'warn',
          risk_level: 'unknown',
          summary: `AI 安全预审核失败：${errorText(e, '无法连接模型服务')}`,
          reasons: ['预审核未完成，请确认命令安全后再执行'],
        },
      });
    } finally {
      setReviewBusy(null);
    }
  };

  const confirmExecute = async () => {
    const pending = pendingExec;
    setPendingExec(null);
    if (!pending) return;
    const ok = await sendInput(pending.command, true);
    if (ok) setLastReview(pending.review);
  };

  const renderAssistantContent = (content: string, idx: number) => {
    const segments = splitCodeBlocks(content);
    return segments.map((seg, i) =>
      seg.type === 'code' ? (
        <div key={i} className="terminal-ai-code">
          <div className="terminal-ai-code-head">
            <span>{seg.lang || 'shell'}</span>
            {isExecutableLang(seg.lang) && (
              <span className="terminal-ai-code-actions">
                <button type="button" disabled={!connected || reviewBusy !== null} onClick={() => void insertCommand(seg.content)}>
                  插入终端
                </button>
                <button type="button" disabled={!connected || reviewBusy !== null} onClick={() => void executeCommand(seg.content)}>
                  {reviewBusy === seg.content ? '审核中…' : '执行'}
                </button>
              </span>
            )}
          </div>
          <pre className="mono">{seg.content}</pre>
        </div>
      ) : (
        <div key={`${idx}-${i}`} className="terminal-ai-text">{seg.content.replace(/^\n+|\n+$/g, '')}</div>
      ),
    );
  };

  if (collapsed) {
    return (
      <aside className="terminal-ai-panel terminal-ai-panel-collapsed" aria-label="终端 AI 助手">
        <button
          type="button"
          className="side-rail-toggle"
          onClick={onToggleCollapsed}
          title="展开 AI 助手侧边栏"
          aria-label="展开 AI 助手侧边栏"
        >
          <Bot size={16} />
        </button>
      </aside>
    );
  }

  return (
    <aside className="terminal-ai-panel" aria-label="终端 AI 助手">
      <div className="terminal-ai-head">
        <span className="terminal-ai-title">
          <Bot size={15} /> AI 助手
          <span className="transfer-panel-proto">{session.kind === 'pod' ? 'POD' : 'SSH'}</span>
        </span>
        <span className="terminal-ai-head-actions">
          <button
            type="button"
            className={cx('icon-btn', showToolEvents && 'icon-btn-active')}
            title={showToolEvents ? '隐藏命令执行记录' : '显示命令执行记录'}
            aria-label={showToolEvents ? '隐藏命令执行记录' : '显示命令执行记录'}
            aria-pressed={showToolEvents}
            onClick={() => setShowToolEvents((v) => !v)}
          >
            <Wrench size={14} />
          </button>
          <button
            type="button"
            className="icon-btn"
            title="清空对话"
            aria-label="清空对话"
            onClick={() => { setMessages([]); setError(''); setLastReview(null); }}
            disabled={messages.length === 0 || sending}
          >
            <Eraser size={14} />
          </button>
          <button
            type="button"
            className="icon-btn"
            title="收起右侧边栏"
            aria-label="收起 AI 助手侧边栏"
            onClick={onToggleCollapsed}
          >
            <PanelRightClose size={15} />
          </button>
          <button type="button" className="icon-btn" title="关闭 AI 助手" aria-label="关闭 AI 助手" onClick={onClose}>
            <X size={16} />
          </button>
        </span>
      </div>
      <div className="terminal-ai-messages" ref={listRef}>
        {messages.map((m, i) =>
          m.role === 'user' ? (
            <div key={`u-${i}`} className="terminal-ai-msg terminal-ai-msg-user">{m.content}</div>
          ) : (
            <div key={`a-${i}`} className="terminal-ai-msg terminal-ai-msg-assistant">
              {showToolEvents && m.tool_events && m.tool_events.length > 0 && (
                <div className="terminal-ai-tool-events">
                  <div className="terminal-ai-tool-head">
                    <Wrench size={12} /> 当前设备命令执行 MCP · {m.tool_events.length} 次调用
                  </div>
                  {m.tool_events.map((ev, ti) => (
                    <div
                      key={`${i}-tool-${ti}`}
                      className={cx(
                        'terminal-ai-tool-event',
                        ev.blocked ? 'is-blocked' : ev.ok ? 'is-ok' : 'is-error',
                      )}
                    >
                      <div className="terminal-ai-tool-cmd">
                        <span className="terminal-ai-tool-status">
                          {ev.blocked
                            ? '已阻止'
                            : ev.ok
                              ? `退出码 ${ev.exit_code ?? 0}`
                              : ev.timed_out
                                ? '超时'
                                : ev.error_code || '失败'}
                        </span>
                        <code>{ev.command || ev.name}</code>
                      </div>
                      {ev.error && <div className="terminal-ai-tool-error">{ev.error}</div>}
                      {ev.output && (
                        <details className="terminal-ai-tool-output">
                          <summary>查看输出</summary>
                          <pre className="mono">{ev.output}</pre>
                        </details>
                      )}
                    </div>
                  ))}
                </div>
              )}
              {renderAssistantContent(m.content, i)}
            </div>
          ),
        )}
        {sending && (
          <div className="terminal-ai-msg terminal-ai-msg-assistant">
            <Spinner size={14} /> 思考中…
          </div>
        )}
        {lastReview && !sending && (
          <div className="terminal-ai-review-inline">
            <AiReviewPanel review={lastReview} compact />
          </div>
        )}
      </div>
      <div className="terminal-ai-compose">
        {error && (
          <Alert
            kind="error"
            action={
              <button type="button" className="btn btn-secondary btn-sm" onClick={onOpenAiSettings}>
                <Settings2 size={13} /> 配置
              </button>
            }
          >
            {error}
          </Alert>
        )}
        <textarea
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.altKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              void ask();
            }
          }}
          placeholder="描述要执行的操作或要查询的数据…（Enter 发送，Alt+Enter 换行）"
          title="Enter 发送，Alt+Enter 换行"
          rows={3}
          disabled={sending}
          aria-label="向 AI 助手提问"
        />
        <div className="terminal-ai-compose-row terminal-ai-compose-row-end">
          <button type="button" className="btn btn-primary btn-sm" onClick={() => void ask()} disabled={sending || !input.trim()}>
            {sending ? <Spinner size={13} /> : <Send size={13} />} 发送
          </button>
        </div>
      </div>
      <ConfirmDialog
        open={pendingToolApproval !== null}
        title="AI 请求执行命令"
        message={
          pendingToolApproval ? (
            <div className="terminal-ai-confirm">
              <div className="terminal-ai-confirm-cmd-label">模型请求在当前终端设备执行：</div>
              <pre className={cx('terminal-ai-confirm-cmd', 'mono')}>{pendingToolApproval.command}</pre>
              <div className="terminal-ai-confirm-hint">确认前命令不会执行；拒绝后结果会回传给模型。请仅允许符合你意图的命令。</div>
            </div>
          ) : null
        }
        confirmLabel="允许执行"
        cancelLabel="拒绝"
        danger
        busy={toolDecisionBusy}
        onConfirm={() => void decideToolApproval(true)}
        onClose={() => void decideToolApproval(false)}
      />
      <ConfirmDialog
        open={pendingExec !== null}
        title="AI 安全预审核提示"
        message={
          pendingExec ? (
            <div className="terminal-ai-confirm">
              <AiReviewPanel review={pendingExec.review} />
              <div className="terminal-ai-confirm-cmd-label">即将执行的命令：</div>
              <pre className={cx('terminal-ai-confirm-cmd', 'mono')}>{pendingExec.command}</pre>
              <div className="terminal-ai-confirm-hint">请确认命令符合预期后再继续；紧急情况下可选择取消。</div>
            </div>
          ) : null
        }
        confirmLabel="仍要执行"
        cancelLabel="取消"
        danger={pendingExec?.review.verdict === 'block' || pendingExec?.review.risk_level === 'high'}
        onConfirm={() => void confirmExecute()}
        onClose={() => setPendingExec(null)}
      />
    </aside>
  );
}
