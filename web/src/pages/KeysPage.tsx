import { useMemo } from 'react';
import {
  ChevronRight,
  Download,
  KeyRound,
  Plus,
  RefreshCw,
  Timer,
} from 'lucide-react';
import type { KeyInfo } from '../types';
import { usePersistedState } from '../lib/usePersistedState';
import { AlgoTile, CopyButton, EmptyState, StatusPill, cx } from '../components/ui';
import {
  formatCountdown,
  formatDate,
  formatDateTime,
  keyRemaining,
  shortFingerprint,
} from '../lib/format';

type Filter = 'all' | 'active' | 'ephemeral' | 'due' | 'inactive';

interface Props {
  keys: KeyInfo[];
  now: number;
  onNew: (mode: 'standard' | 'ephemeral') => void;
  onOpenKey: (id: number) => void;
  onExport: (key: KeyInfo) => void;
  onRotate: (key: KeyInfo) => void;
}

function lifecycleCell(key: KeyInfo, now: number) {
  if (key.status === 'active') {
    if (key.expires_at != null) {
      const remaining = key.expires_at - now;
      return (
        <>
          <span className="life-cell life-cell-brass">
            <Timer size={13} />
            剩余 {formatCountdown(remaining)}
          </span>
          <span className="life-sub">{formatDateTime(key.expires_at)} 到期</span>
        </>
      );
    }
    if (key.rotation_due && key.rotate_due_at != null) {
      const overdue = Math.max(0, Math.ceil((now - key.rotate_due_at) / 86400));
      return (
        <>
          <span className="life-cell life-cell-warn">
            <RefreshCw size={13} />
            待轮换
          </span>
          <span className="life-sub">{overdue > 0 ? `已逾期 ${overdue} 天` : '已到轮换时间'}</span>
        </>
      );
    }
    if (key.rotate_due_at != null) {
      const days = Math.max(0, Math.ceil((key.rotate_due_at - now) / 86400));
      return (
        <>
          <span className="life-cell">{days} 天后轮换</span>
          <span className="life-sub">{formatDate(key.rotate_due_at)}</span>
        </>
      );
    }
    return (
      <>
        <span className="life-cell life-cell-muted">长期有效</span>
        <span className="life-sub">未设置到期与轮换</span>
      </>
    );
  }
  if (key.status === 'expired') {
    return (
      <>
        <span className="life-cell life-cell-danger">已过期</span>
        <span className="life-sub">{key.revoked_at ? formatDateTime(key.revoked_at) : formatDateTime(key.expires_at ?? key.created_at)}</span>
      </>
    );
  }
  if (key.status === 'rotated') {
    return (
      <>
        <span className="life-cell life-cell-muted">已轮换</span>
        <span className="life-sub">{key.revoked_at ? formatDateTime(key.revoked_at) : '已由新密钥替代'}</span>
      </>
    );
  }
  return (
    <>
      <span className="life-cell life-cell-danger">已撤销</span>
      <span className="life-sub">{key.revoked_at ? formatDateTime(key.revoked_at) : '不再可用'}</span>
    </>
  );
}

export function KeysPage({ keys, now, onNew, onOpenKey, onExport, onRotate }: Props) {
  const [filter, setFilter] = usePersistedState<Filter>('keys.filter', 'all', (raw) =>
    raw === 'all' || raw === 'active' || raw === 'ephemeral' || raw === 'due' || raw === 'inactive' ? raw : 'all',
  );

  const counts = useMemo(() => {
    const active = keys.filter((k) => k.status === 'active');
    return {
      all: keys.length,
      active: active.length,
      ephemeral: active.filter((k) => k.is_ephemeral).length,
      due: active.filter((k) => k.rotation_due).length,
      inactive: keys.filter((k) => k.status !== 'active').length,
    };
  }, [keys]);

  const visible = useMemo(() => {
    let list = keys;
    if (filter === 'active') list = keys.filter((k) => k.status === 'active');
    else if (filter === 'ephemeral') list = keys.filter((k) => k.status === 'active' && k.is_ephemeral);
    else if (filter === 'due') list = keys.filter((k) => k.status === 'active' && k.rotation_due);
    else if (filter === 'inactive') list = keys.filter((k) => k.status !== 'active');
    if (filter === 'ephemeral') {
      list = [...list].sort((a, b) => (a.expires_at ?? Infinity) - (b.expires_at ?? Infinity));
    }
    if (filter === 'due') {
      list = [...list].sort((a, b) => (a.rotate_due_at ?? Infinity) - (b.rotate_due_at ?? Infinity));
    }
    return list;
  }, [keys, filter]);

  const tabs: { id: Filter; label: string; count: number }[] = [
    { id: 'all', label: '全部', count: counts.all },
    { id: 'active', label: '活跃', count: counts.active },
    { id: 'ephemeral', label: '临时密钥', count: counts.ephemeral },
    { id: 'due', label: '待轮换', count: counts.due },
    { id: 'inactive', label: '已停用', count: counts.inactive },
  ];

  return (
    <div className="page-stack">
      <div className="page-actions">
        <div className="filter-tabs" role="tablist" aria-label="筛选密钥">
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
              <span className="filter-count">{t.count}</span>
            </button>
          ))}
        </div>
        <div className="page-actions-right">
          <button type="button" className="btn btn-secondary" onClick={() => onNew('ephemeral')}>
            <Timer size={15} /> 新建临时密钥
          </button>
          <button type="button" className="btn btn-primary" onClick={() => onNew('standard')}>
            <Plus size={16} /> 新建密钥
          </button>
        </div>
      </div>

      {keys.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<KeyRound size={26} />}
            title="保险库中还没有密钥"
            description="新建 SSH 密钥，或从 ~/.ssh 导入已有密钥。"
            action={
              <div className="empty-actions">
                <button type="button" className="btn btn-primary" onClick={() => onNew('standard')}>
                  <Plus size={16} /> 新建密钥
                </button>
                <button type="button" className="btn btn-secondary" onClick={() => onNew('ephemeral')}>
                  <Timer size={15} /> 新建临时密钥
                </button>
              </div>
            }
          />
        </div>
      ) : visible.length === 0 ? (
        <div className="card">
          <EmptyState
            compact
            icon={<KeyRound size={22} />}
            title="这个分类下暂时没有密钥"
            description={
              filter === 'due'
                ? '所有活跃密钥都还在轮换周期内，无需处理。'
                : filter === 'ephemeral'
                  ? '临时密钥到期后会自动失效并归档到「已停用」。'
                  : '切换其他筛选条件查看。'
            }
            action={
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setFilter('all')}>
                查看全部密钥
              </button>
            }
          />
        </div>
      ) : (
        <div className="card table-card">
          <div className="table-scroll">
            <table className="table keys-table">
              <thead>
                <tr>
                  <th>密钥</th>
                  <th>算法</th>
                  <th>指纹</th>
                  <th>状态</th>
                  <th>口令</th>
                  <th>生命周期</th>
                  <th className="th-actions">操作</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((key) => {
                  const active = key.status === 'active';
                  const remaining = keyRemaining(key, now);
                  return (
                    <tr
                      key={key.id}
                      className="row-clickable"
                      tabIndex={0}
                      onClick={() => onOpenKey(key.id)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          onOpenKey(key.id);
                        }
                      }}
                    >
                      <td>
                        <div className="key-cell">
                          <AlgoTile typeId={key.type_id} />
                          <div className="key-cell-text">
                            <div className="key-cell-name">
                              <span>{key.name}</span>
                              {key.is_ephemeral && active && <span className="mini-tag mini-tag-brass">临时</span>}
                              {key.rotation_due && active && <span className="mini-tag mini-tag-warn">待轮换</span>}
                            </div>
                            <div className="key-cell-sub">{key.comment || '无注释'}</div>
                          </div>
                        </div>
                      </td>
                      <td className="col-algo">
                        <span className="algo-name">{key.type_label}</span>
                        <span className="algo-bits">{key.bits} 位</span>
                      </td>
                      <td className="col-fp">
                        <div className="fp-cell">
                          <span className="mono fp-text" title={key.fingerprint}>
                            {shortFingerprint(key.fingerprint)}
                          </span>
                          <CopyButton text={key.fingerprint} title="复制指纹" />
                        </div>
                      </td>
                      <td>
                        <StatusPill status={key.status} />
                      </td>
                      <td className="col-pass">
                        {key.passphrase_known ? (
                          <span className="chip-soft chip-moss">
                            <KeyRound size={12} /> 已保存
                          </span>
                        ) : key.has_passphrase ? (
                          <span className="chip-soft chip-warn">未验证</span>
                        ) : (
                          <span className="chip-soft chip-muted">无口令</span>
                        )}
                      </td>
                      <td className="col-life">
                        <div className="life-cell-wrap">{lifecycleCell(key, now)}</div>
                        {active && key.is_ephemeral && remaining != null && (
                          <div className="life-bar">
                            <span
                              style={{
                                width: `${Math.max(
                                  0,
                                  Math.min(100, ((key.expires_at! - now) / Math.max(1, key.expires_at! - key.created_at)) * 100),
                                )}%`,
                              }}
                            />
                          </div>
                        )}
                      </td>
                      <td className="td-actions">
                        <div className="row-actions">
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={!active}
                            title={active ? '导出到 ~/.ssh' : '只有活跃密钥可以导出'}
                            onClick={(e) => {
                              e.stopPropagation();
                              onExport(key);
                            }}
                          >
                            <Download size={14} /> 导出
                          </button>
                          <button
                            type="button"
                            className="icon-btn"
                            disabled={!active}
                            title={active ? '轮换密钥' : '只有活跃密钥可以轮换'}
                            aria-label="轮换密钥"
                            onClick={(e) => {
                              e.stopPropagation();
                              if (active) onRotate(key);
                            }}
                          >
                            <RefreshCw size={15} />
                          </button>
                          <ChevronRight size={17} className="row-chevron" aria-hidden />
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="table-foot">
            <span>
              显示 {visible.length} / {keys.length} 把密钥
            </span>
            <span className="table-foot-hint">点击任意行查看详情、口令与部署位置</span>
          </div>
        </div>
      )}
    </div>
  );
}
