import { useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, RefreshCw, ScrollText } from 'lucide-react';
import { api, ApiError } from '../api';
import type { AuditEntry, RequestLogEntry } from '../types';
import { EmptyState, Spinner, cx } from '../components/ui';
import { ActivityIcon, actionMeta, type ActivityCategory } from '../components/ActivityItem';
import { formatClock, formatDateTime, relativeTime } from '../lib/format';
import { usePersistedState } from '../lib/usePersistedState';

interface Props {
  entries: AuditEntry[];
  now: number;
}

type Filter = 'all' | ActivityCategory;
type Mode = 'operations' | 'requests';

function prettyPayload(raw: string): string {
  if (!raw) return '';
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function statusTone(status: number): string {
  if (status >= 500) return 'danger';
  if (status >= 400) return 'warn';
  if (status >= 300) return 'steel';
  return 'moss';
}

export function AuditPage({ entries, now }: Props) {
  const [mode, setMode] = usePersistedState<Mode>('audit.mode', 'operations', (raw) =>
    raw === 'operations' || raw === 'requests' ? raw : 'operations',
  );
  const [filter, setFilter] = usePersistedState<Filter>('audit.filter', 'all', (raw) =>
    raw === 'all' || raw === 'key' || raw === 'host' || raw === 'vault' || raw === 'other' ? raw : 'all',
  );
  const [requests, setRequests] = useState<RequestLogEntry[]>([]);
  const [reqLoading, setReqLoading] = useState(false);
  const [reqError, setReqError] = useState('');

  const loadRequests = useCallback(async () => {
    setReqLoading(true);
    try {
      const data = await api.listRequestLog(200);
      setRequests(data.entries);
      setReqError('');
    } catch (e) {
      setReqError(e instanceof ApiError ? e.message : '无法加载请求日志');
    } finally {
      setReqLoading(false);
    }
  }, []);

  useEffect(() => {
    if (mode !== 'requests') return;
    void loadRequests();
    const id = window.setInterval(() => void loadRequests(), 5000);
    return () => window.clearInterval(id);
  }, [mode, loadRequests]);

  const counts = useMemo(() => {
    const c: Record<Filter, number> = { all: entries.length, key: 0, host: 0, vault: 0, other: 0 };
    for (const e of entries) c[actionMeta(e.action).category] += 1;
    return c;
  }, [entries]);

  const visible = useMemo(
    () => (filter === 'all' ? entries : entries.filter((e) => actionMeta(e.action).category === filter)),
    [entries, filter],
  );

  const tabs: { id: Filter; label: string }[] = [
    { id: 'all', label: '全部' },
    { id: 'key', label: '密钥' },
    { id: 'host', label: '主机' },
    { id: 'vault', label: '保险库' },
  ];

  return (
    <div className="page-stack">
      <div className="page-actions">
        <div className="audit-mode-row">
          <div className="filter-tabs" role="tablist" aria-label="日志类型">
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'operations'}
              className={cx('filter-tab', mode === 'operations' && 'filter-tab-active')}
              onClick={() => setMode('operations')}
            >
              操作日志
              <span className="filter-count">{entries.length}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'requests'}
              className={cx('filter-tab', mode === 'requests' && 'filter-tab-active')}
              onClick={() => setMode('requests')}
            >
              请求日志
            </button>
          </div>
          {mode === 'operations' && (
            <div className="filter-tabs" role="tablist" aria-label="筛选活动日志">
              {tabs.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={filter === t.id}
                  className={cx('filter-tab', filter === t.id && 'filter-tab-active')}
                  onClick={() => setFilter(t.id)}
                >
                  {t.label}
                  <span className="filter-count">{counts[t.id]}</span>
                </button>
              ))}
            </div>
          )}
        </div>
        {mode === 'operations' ? (
          <div className="page-actions-info page-actions-info-muted">操作记录脱敏后加密存储，不包含私钥、口令或密码原文</div>
        ) : (
          <div className="audit-request-actions">
            <span className="page-actions-info page-actions-info-muted">请求与载荷递归脱敏后加密存储；终端输入流与高频只读轮询不记录</span>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void loadRequests()} disabled={reqLoading}>
              {reqLoading ? <Spinner size={13} /> : <RefreshCw size={13} />} 刷新
            </button>
          </div>
        )}
      </div>

      <div className="card">
        {mode === 'operations' ? (
          visible.length === 0 ? (
            <EmptyState
              compact
              icon={<ScrollText size={22} />}
              title={entries.length === 0 ? '还没有操作记录' : '该分类下暂无记录'}
              description={
                entries.length === 0
                  ? '创建密钥、导出到 ~/.ssh、轮换、撤销以及管理主机等操作都会记录在这里，方便回溯每一次凭据变更。'
                  : '切换其他分类查看，或进行新的操作后再回来。'
              }
            />
          ) : (
            <ol className="audit-list">
              {visible.map((e) => {
                const meta = actionMeta(e.action);
                return (
                  <li key={e.id} className="audit-item">
                    <ActivityIcon action={e.action} />
                    <div className="audit-main">
                      <div className="audit-title-row">
                        <span className="audit-label">{meta.label}</span>
                        {e.subject && <span className="audit-subject">{e.subject}</span>}
                      </div>
                      {e.detail && <div className="audit-detail">{e.detail}</div>}
                    </div>
                    <div className="audit-time" title={formatDateTime(e.ts)}>
                      <span className="audit-relative">{relativeTime(e.ts, now)}</span>
                      <span className="audit-exact mono">{formatClock(e.ts)}</span>
                    </div>
                  </li>
                );
              })}
            </ol>
          )
        ) : reqError ? (
          <EmptyState
            compact
            icon={<Activity size={22} />}
            title="无法加载请求日志"
            description={reqError}
          />
        ) : requests.length === 0 ? (
          <EmptyState
            compact
            icon={<Activity size={22} />}
            title={reqLoading ? '正在加载请求日志…' : '还没有请求记录'}
            description="界面 API 与 MCP 请求会记录方法、路径、状态码、脱敏载荷与错误信息，便于问题排查与安全审核。"
          />
        ) : (
          <ol className="audit-list">
            {requests.map((r) => (
              <li key={r.id} className="audit-item request-log-item">
                <span className={cx('activity-icon', `tone-${statusTone(r.status)}`)}>
                  <Activity size={16} />
                </span>
                <div className="audit-main">
                  <div className="audit-title-row">
                    <span className={cx('request-source-tag', `tone-${r.source === 'mcp' ? 'brass' : 'steel'}`)}>
                      {r.source === 'mcp' ? 'MCP' : 'UI'}
                    </span>
                    <span className="request-method mono">{r.method || '-'}</span>
                    <span className="request-path mono">{r.path}</span>
                    <span className={cx('request-status mono', `tone-${statusTone(r.status)}`)}>{r.status}</span>
                    {r.operation && <span className="audit-subject">{r.operation}</span>}
                    {r.duration_ms > 0 && <span className="request-duration mono">{r.duration_ms} ms</span>}
                  </div>
                  {r.query && <div className="request-meta"><span className="request-meta-label">查询</span><span className="mono">{r.query}</span></div>}
                  {r.client && <div className="request-meta"><span className="request-meta-label">客户端</span><span>{r.client}</span></div>}
                  {(r.error_code || r.error_message) && (
                    <div className="request-error">
                      {r.error_code && <span className="request-error-code mono">{r.error_code}</span>}
                      {r.error_message && <span>{r.error_message}</span>}
                    </div>
                  )}
                  {r.payload && (
                    <details className="request-payload-details">
                      <summary>脱敏请求载荷</summary>
                      <pre className="request-payload mono">{prettyPayload(r.payload)}</pre>
                    </details>
                  )}
                </div>
                <div className="audit-time" title={formatDateTime(r.ts)}>
                  <span className="audit-relative">{relativeTime(r.ts, now)}</span>
                  <span className="audit-exact mono">{formatClock(r.ts)}</span>
                </div>
              </li>
            ))}
          </ol>
        )}
      </div>
    </div>
  );
}
