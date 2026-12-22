import { ShieldAlert, TriangleAlert } from 'lucide-react';
import type { McpCommand, McpRiskAssessment, McpRiskReason, McpToolName } from '../types';
import { cx } from './ui';
import { formatTtl } from '../lib/format';

export function commandScope(tool: McpToolName): 'ssh' | 'kubernetes' {
  return tool === 'ssh_exec' || tool === 'list_hosts' ? 'ssh' : 'kubernetes';
}

export function commandSummary(cmd: McpCommand): string {
  switch (cmd.tool) {
    case 'list_hosts':
      return 'list_hosts · 列出远程主机连接元数据';
    case 'list_kube_configs':
      return 'list_kube_configs · 列出 kubeconfig 摘要';
    case 'ssh_exec':
      return `${cmd.sudo ? 'sudo ' : ''}ssh_exec 主机 #${cmd.host_id}${cmd.host_name ? `（${cmd.host_name}）` : ''}：${cmd.command ?? ''}`;
    case 'kubectl': {
      const cfg = cmd.config_name || (cmd.config_id != null ? `#${cmd.config_id}` : '');
      return `kubectl ${cfg ? `[${cfg}] ` : ''}${(cmd.args ?? []).join(' ')}`;
    }
    default:
      return String(cmd.tool);
  }
}

export function McpRiskTag({ level, title }: { level?: string; title?: string }) {
  if (level !== 'high' && level !== 'medium') return null;
  return (
    <span className={cx('mcp-risk-tag', `mcp-risk-tag-${level}`)} title={title || (level === 'high' ? '高风险操作' : '需注意的操作')}>
      {level === 'high' ? <ShieldAlert size={11} /> : <TriangleAlert size={11} />}
      {level === 'high' ? '高风险' : '需注意'}
    </span>
  );
}

export function McpRiskPanel({ risk, compact }: { risk?: McpRiskAssessment; compact?: boolean }) {
  if (!risk || risk.level === 'low' || !risk.reasons?.length) return null;
  const high = risk.level === 'high';
  return (
    <div
      className={cx('mcp-risk-panel', high ? 'mcp-risk-panel-high' : 'mcp-risk-panel-medium', compact && 'mcp-risk-panel-compact')}
      data-risk-level={risk.level}
      role={high ? 'alert' : 'status'}
    >
      <div className="mcp-risk-head">
        {high ? <ShieldAlert size={17} /> : <TriangleAlert size={16} />}
        <div className="mcp-risk-head-text">
          <strong>{high ? '高风险操作提示' : '风险提示'}</strong>
          <span>{risk.summary}</span>
        </div>
      </div>
      <ul className="mcp-risk-reasons">
        {risk.reasons.map((r, i) => (
          <li key={`${r.code}-${r.command_index ?? 'global'}-${i}`} className={cx('mcp-risk-reason', `mcp-risk-reason-${r.severity}`)}>
            <span className={cx('mcp-risk-sev', r.severity === 'high' ? 'mcp-risk-sev-high' : 'mcp-risk-sev-medium')}>
              {r.severity === 'high' ? '高风险' : '需注意'}
            </span>
            <div className="mcp-risk-reason-text">
              <strong>
                {r.title}
                {typeof r.command_index === 'number' && <span className="mcp-risk-cmd-ref">命令 #{r.command_index + 1}</span>}
              </strong>
              <span>{r.detail}</span>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

interface Props {
  commands: McpCommand[];
  compact?: boolean;
  riskReasons?: McpRiskReason[];
}

export function McpCommandList({ commands, compact, riskReasons }: Props) {
  if (!commands.length) {
    return <div className="mcp-cmd-empty">（未列出自定义命令）</div>;
  }
  return (
    <div className={cx('mcp-cmd-list', compact && 'mcp-cmd-list-compact')}>
      {commands.map((cmd, idx) => {
        const scope = commandScope(cmd.tool);
        const itemReasons = (riskReasons ?? []).filter((r) => r.command_index === idx);
        const itemLevel = itemReasons.some((r) => r.severity === 'high')
          ? 'high'
          : itemReasons.some((r) => r.severity === 'medium')
            ? 'medium'
            : null;
        const riskTag = <McpRiskTag level={itemLevel ?? undefined} title={itemReasons.map((r) => r.title).join('；')} />;
        return (
          <div
            key={`${cmd.tool}-${idx}`}
            className={cx(
              'mcp-cmd-item',
              compact && 'mcp-cmd-item-compact',
              itemLevel && `mcp-cmd-item-risk-${itemLevel}`,
            )}
            data-risk={itemLevel ?? undefined}
          >
            <span className={cx('mcp-cmd-badge', `mcp-cmd-badge-${scope}`)}>{scope === 'ssh' ? 'SSH' : 'K8s'}</span>
            <div className="mcp-cmd-body">
              {cmd.tool === 'ssh_exec' && (
                <>
                  <div className="mcp-cmd-head">
                    <code>ssh_exec</code>
                    {cmd.sudo && <span className="mcp-cmd-sudo">sudo</span>}
                    <span className="mcp-cmd-target">
                      主机 #{cmd.host_id}
                      {cmd.host_name ? ` · ${cmd.host_name}` : ''}
                    </span>
                    {riskTag}
                  </div>
                  <code className="mcp-cmd-code">{cmd.command}</code>
                </>
              )}
              {cmd.tool === 'kubectl' && (
                <>
                  <div className="mcp-cmd-head">
                    <code>kubectl</code>
                    <span className="mcp-cmd-target">
                      kubeconfig：{cmd.config_name || `#${cmd.config_id ?? '?'}`}
                      {cmd.config_filename && cmd.config_filename !== cmd.config_name ? `（${cmd.config_filename}）` : ''}
                    </span>
                    {riskTag}
                  </div>
                  <code className="mcp-cmd-code">{(cmd.args ?? []).join(' ') || '（空参数）'}</code>
                </>
              )}
              {cmd.tool === 'list_hosts' && (
                <div className="mcp-cmd-head">
                  <code>list_hosts</code>
                  <span className="mcp-cmd-target">列出远程主机连接元数据（可按类型过滤）</span>
                </div>
              )}
              {cmd.tool === 'list_kube_configs' && (
                <div className="mcp-cmd-head">
                  <code>list_kube_configs</code>
                  <span className="mcp-cmd-target">列出 kubeconfig 摘要（不含凭据）</span>
                </div>
              )}
              {itemReasons.length > 0 && (
                <div className="mcp-cmd-risk-hints">
                  {itemReasons.map((r, i) => (
                    <div key={`${r.code}-${i}`} className={cx('mcp-cmd-risk-hint', `mcp-cmd-risk-hint-${r.severity}`)}>
                      {r.severity === 'high' ? <ShieldAlert size={11} /> : <TriangleAlert size={11} />}
                      <span>{r.title}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function mcpTtlOptions(requested: number): { value: string; label: string }[] {
  const presets = [
    { value: 900, label: '15 分钟' },
    { value: 3600, label: '1 小时' },
    { value: 14400, label: '4 小时' },
    { value: 86400, label: '24 小时' },
  ];
  const valid = Number.isInteger(requested) && requested >= 60 && requested <= 7 * 86400;
  const hasPreset = presets.some((o) => o.value === requested);
  const opts = presets.map((o) => ({ value: String(o.value), label: o.label }));
  if (valid && !hasPreset) opts.unshift({ value: String(requested), label: `请求 ${formatTtl(requested)}` });
  return opts;
}
