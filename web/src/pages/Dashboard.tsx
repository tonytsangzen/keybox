import type { ReactNode } from 'react';
import {
  ArrowRight,
  FileKey,
  History,
  KeyRound,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Timer,
  Upload,
} from 'lucide-react';
import type { AuditEntry, HostInfo, KeyInfo, Page, ScanResult } from '../types';
import { AlgoTile, EmptyState, cx } from '../components/ui';
import { ActivityIcon, actionMeta } from '../components/ActivityItem';
import {
  formatCountdown,
  formatDate,
  formatTtl,
  relativeTime,
} from '../lib/format';

interface Props {
  keys: KeyInfo[];
  hosts: HostInfo[];
  scan: ScanResult | null;
  audit: AuditEntry[];
  now: number;
  onNew: (mode: 'standard' | 'ephemeral') => void;
  onOpenKey: (id: number) => void;
  onNavigate: (page: Page) => void;
  onOpenSshImport: () => void;
}

function Metric({
  icon,
  tone,
  value,
  label,
  sub,
}: {
  icon: ReactNode;
  tone: 'brass' | 'moss' | 'steel' | 'danger';
  value: number;
  label: string;
  sub: string;
}) {
  return (
    <div className="card metric-card">
      <div className="metric-top">
        <span className={cx('metric-icon', `tone-${tone}`)}>{icon}</span>
        <span className="metric-label">{label}</span>
      </div>
      <div className="metric-value">{value}</div>
      <div className="metric-sub">{sub}</div>
    </div>
  );
}

export function Dashboard({ keys, hosts, scan, audit, now, onNew, onOpenKey, onNavigate, onOpenSshImport }: Props) {
  const activeKeys = keys.filter((k) => k.status === 'active');
  const ephemeral = activeKeys
    .filter((k) => k.is_ephemeral && k.expires_at != null)
    .sort((a, b) => (a.expires_at ?? 0) - (b.expires_at ?? 0));

  const rotationItems = activeKeys
    .filter((k) => k.rotate_after_days != null && k.rotate_due_at != null)
    .map((k) => {
      const dueAt = k.rotate_due_at as number;
      const daysLeft = Math.ceil((dueAt - now) / 86400);
      return { key: k, dueAt, daysLeft, overdue: k.rotation_due || daysLeft <= 0 };
    })
    .filter((x) => x.overdue || x.daysLeft <= 14)
    .sort((a, b) => a.dueAt - b.dueAt);

  const overdueCount = rotationItems.filter((x) => x.overdue).length;
  const soonCount = rotationItems.length - overdueCount;
  const deployments = keys.reduce((n, k) => n + k.deployments.length, 0);
  const importable = scan?.candidates.filter((c) => !c.imported).length ?? 0;

  return (
    <div className="page-stack">
      <div className="dash-hero-row">
        <section className="card hero-card">
          <div className="hero-content">
            <div className="hero-eyebrow">VAULT OVERVIEW</div>
            {keys.length === 0 ? (
              <>
                <h2 className="hero-title">你的保险库还是空的</h2>
                <p className="hero-desc">
                  创建第一把 SSH 密钥，或从 <code>~/.ssh</code> 导入已有密钥。所有私钥与口令都会用主密码加密保存在本机。
                </p>
                <div className="hero-actions">
                  <button type="button" className="btn btn-primary" onClick={() => onNew('standard')}>
                    <Plus size={16} /> 新建密钥
                  </button>
                  <button type="button" className="btn btn-hero-ghost" onClick={onOpenSshImport}>
                    <Upload size={15} /> 从 ~/.ssh 导入
                  </button>
                </div>
              </>
            ) : (
              <>
                <h2 className="hero-title">
                  <span className="hero-num">{activeKeys.length}</span> 把密钥正在生效
                </h2>
                <p className="hero-desc">
                  保险库共保存 {keys.length} 把密钥 · 绑定 {hosts.length} 台远程主机 · 已向 ~/.ssh 部署 {deployments} 个文件
                  {ephemeral.length > 0 ? ` · ${ephemeral.length} 把临时密钥倒计时中` : ''}。
                </p>
                <div className="hero-actions">
                  <button type="button" className="btn btn-primary" onClick={() => onNew('standard')}>
                    <Plus size={16} /> 新建密钥
                  </button>
                  <button type="button" className="btn btn-hero-ghost" onClick={() => onNew('ephemeral')}>
                    <Timer size={15} /> 新建临时密钥
                  </button>
                </div>
              </>
            )}
          </div>
          <div className="hero-art" aria-hidden>
            <span className="hero-ring hero-ring-1" />
            <span className="hero-ring hero-ring-2" />
            <span className="hero-ring hero-ring-3" />
            <span className="hero-key">
              <KeyRound size={64} strokeWidth={1.1} />
            </span>
            <span className="hero-art-label">AES-256-GCM · OPENSSH</span>
          </div>
        </section>

        <section className="card dash-ephemeral">
          <div className="card-head">
            <div>
              <h2 className="card-title">
                <Timer size={16} /> 临时密钥
              </h2>
              <div className="card-sub">到期自动失效，并清理部署文件</div>
            </div>
            <span className="count-pill">{ephemeral.length}</span>
          </div>
          {ephemeral.length === 0 ? (
            <EmptyState
              compact
              icon={<Timer size={20} />}
              title="没有生效中的临时密钥"
              description="为一次性运维或 CI 任务创建带有效期的密钥，到期自动失效。"
              action={
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => onNew('ephemeral')}>
                  <Plus size={14} /> 新建临时密钥
                </button>
              }
            />
          ) : (
            <div className="ephemeral-list">
              {ephemeral.slice(0, 4).map((k) => {
                const remaining = (k.expires_at as number) - now;
                const total = Math.max(1, (k.expires_at as number) - k.created_at);
                const pct = Math.max(0, Math.min(100, (remaining / total) * 100));
                return (
                  <button key={k.id} type="button" className="ephemeral-row" onClick={() => onOpenKey(k.id)}>
                    <AlgoTile typeId={k.type_id} size="sm" />
                    <div className="ephemeral-main">
                      <div className="ephemeral-name">{k.name}</div>
                      <div className="ephemeral-sub">
                        {k.type_label} · 有效期 {formatTtl(total)}
                      </div>
                      <div className="ephemeral-bar">
                        <span style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                    <div className="ephemeral-time">
                      <span className="mono">{formatCountdown(remaining)}</span>
                      <em>剩余</em>
                    </div>
                  </button>
                );
              })}
              {ephemeral.length > 4 && (
                <button type="button" className="link-btn ephemeral-more" onClick={() => onNavigate('keys')}>
                  还有 {ephemeral.length - 4} 把临时密钥
                  <ArrowRight size={13} />
                </button>
              )}
            </div>
          )}
        </section>
      </div>

      <div className="metric-grid">
        <Metric
          icon={<KeyRound size={18} />}
          tone="brass"
          value={activeKeys.length}
          label="活跃密钥"
          sub={`共 ${keys.length} 把 · ${ephemeral.length} 把临时`}
        />
        <Metric
          icon={<RefreshCw size={18} />}
          tone={overdueCount > 0 ? 'danger' : 'steel'}
          value={overdueCount}
          label="到期待轮换"
          sub={soonCount > 0 ? `${soonCount} 把将在 14 天内到期` : '暂无临期密钥'}
        />
        <Metric
          icon={<Server size={18} />}
          tone="moss"
          value={hosts.length}
          label="远程主机"
          sub={hosts.length > 0 ? `${hosts.filter((h) => h.auth_type === 'key').length} 台使用密钥认证` : '尚未登记远程主机'}
        />
        <Metric
          icon={<FileKey size={18} />}
          tone="steel"
          value={deployments}
          label="已部署到 ~/.ssh"
          sub={importable > 0 ? `另有 ${importable} 把本地密钥可导入` : '私钥 0600 · 公钥 0644'}
        />
      </div>

      <div className="dash-bottom-row">
        <section className="card">
          <div className="card-head">
            <div>
              <h2 className="card-title">
                <RefreshCw size={16} /> 轮换提醒
              </h2>
              <div className="card-sub">已到期与 14 天内需要轮换的活跃密钥</div>
            </div>
            <span className="count-pill">{rotationItems.length}</span>
          </div>
          {rotationItems.length === 0 ? (
            <EmptyState
              compact
              icon={<ShieldCheck size={20} />}
              title="轮换节奏健康"
              description={
                activeKeys.some((k) => k.rotate_after_days != null)
                  ? '所有设置了轮换周期的活跃密钥都还在安全期内，暂时无需处理。'
                  : '还没有活跃密钥设置轮换周期。新建密钥时可以设置 30 / 60 / 90 天提醒。'
              }
            />
          ) : (
            <div className="rotation-list">
              {rotationItems.map(({ key, dueAt, daysLeft, overdue }) => (
                <div key={key.id} className="rotation-row">
                  <AlgoTile typeId={key.type_id} size="sm" />
                  <div className="rotation-main">
                    <div className="rotation-name">{key.name}</div>
                    <div className="rotation-sub">
                      每 {key.rotate_after_days} 天 · {overdue ? `已逾期 ${Math.abs(daysLeft)} 天` : `还有 ${daysLeft} 天`}（{formatDate(dueAt)}）
                    </div>
                  </div>
                  <span className={cx('chip-soft', overdue ? 'chip-danger' : 'chip-warn')}>{overdue ? '待轮换' : '即将到期'}</span>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => onOpenKey(key.id)}>
                    查看
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="card">
          <div className="card-head">
            <div>
              <h2 className="card-title">
                <History size={16} /> 最近活动
              </h2>
              <div className="card-sub">密钥、主机与保险库的关键变更</div>
            </div>
            <button type="button" className="link-btn" onClick={() => onNavigate('audit')}>
              查看全部 <ArrowRight size={13} />
            </button>
          </div>
          {audit.length === 0 ? (
            <EmptyState compact icon={<History size={20} />} title="暂无操作记录" description="你的每一次密钥变更都会记录在这里。" />
          ) : (
            <ul className="activity-list">
              {audit.slice(0, 6).map((e) => {
                const meta = actionMeta(e.action);
                return (
                  <li key={e.id} className="activity-row">
                    <ActivityIcon action={e.action} size="sm" />
                    <div className="activity-main">
                      <div className="activity-title">
                        <strong>{meta.label}</strong>
                        {e.subject && <span>{e.subject}</span>}
                      </div>
                      <div className="activity-detail">{e.detail}</div>
                    </div>
                    <span className="activity-time">{relativeTime(e.ts, now)}</span>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}
