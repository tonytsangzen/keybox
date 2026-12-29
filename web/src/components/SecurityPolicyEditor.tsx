import type { SecurityPolicyMode, SecurityPolicyModes, SecurityPolicyOverrides } from '../types';

export const SECURITY_LEVELS: Array<keyof SecurityPolicyModes> = ['none', 'low', 'high'];
export const SECURITY_MODES: SecurityPolicyMode[] = ['allow', 'deny', 'approve'];

export const DEFAULT_SECURITY_POLICY: SecurityPolicyModes = {
  none: 'allow',
  low: 'approve',
  high: 'approve',
};

export const EMPTY_SECURITY_OVERRIDES: SecurityPolicyOverrides = {
  none: null,
  low: null,
  high: null,
};

export function securityRiskLabel(level: keyof SecurityPolicyModes): string {
  return level === 'none' ? '无风险' : level === 'low' ? '低风险' : '高风险';
}

export function securityModeLabel(mode: SecurityPolicyMode): string {
  return mode === 'allow' ? '允许' : mode === 'deny' ? '禁止' : '审批';
}

export function effectiveSecurityPolicy(
  global: SecurityPolicyModes,
  groupOverrides?: SecurityPolicyOverrides | null,
  deviceOverrides?: SecurityPolicyOverrides | null,
): SecurityPolicyModes {
  const merge = (base: SecurityPolicyModes, overrides?: SecurityPolicyOverrides | null): SecurityPolicyModes => ({
    none: overrides?.none ?? base.none,
    low: overrides?.low ?? base.low,
    high: overrides?.high ?? base.high,
  });
  return merge(merge(global, groupOverrides), deviceOverrides);
}

export function SecurityPolicyOverrideFields({
  overrides,
  effective,
  disabled,
  onChange,
  sshOverride,
  sshEffective,
  onSshChange,
}: {
  overrides: SecurityPolicyOverrides;
  effective?: SecurityPolicyModes;
  disabled?: boolean;
  onChange: (next: SecurityPolicyOverrides) => void;
  sshOverride?: SecurityPolicyMode | null;
  sshEffective?: SecurityPolicyMode;
  onSshChange?: (mode: SecurityPolicyMode | null) => void;
}) {
  return (
    <div className="policy-override-fields">
      {SECURITY_LEVELS.map((level) => (
        <label key={level} className="policy-override-cell">
          <span className="policy-level-mini">{securityRiskLabel(level)}</span>
          <select
            className="select input-sm policy-mode-select"
            value={overrides[level] ?? ''}
            disabled={disabled}
            title={effective ? `${securityRiskLabel(level)}当前生效：${securityModeLabel(effective[level])}` : undefined}
            aria-label={`${securityRiskLabel(level)}授权策略`}
            onChange={(e) => {
              const raw = e.target.value;
              onChange({ ...overrides, [level]: raw === '' ? null : (raw as SecurityPolicyMode) });
            }}
          >
            <option value="">继承</option>
            {SECURITY_MODES.map((mode) => (
              <option key={mode} value={mode}>
                {securityModeLabel(mode)}
              </option>
            ))}
          </select>
          {effective && <span className="policy-effective-mini">生效：{securityModeLabel(effective[level])}</span>}
        </label>
      ))}
      {onSshChange && (
        <label className="policy-override-cell policy-override-cell-ssh">
          <span className="policy-level-mini">SSH 接管</span>
          <select
            className="select input-sm policy-mode-select"
            value={sshOverride ?? ''}
            disabled={disabled}
            title={sshEffective ? `SSH 接管当前生效：${securityModeLabel(sshEffective)}` : undefined}
            aria-label="SSH 接管授权策略"
            onChange={(e) => {
              const raw = e.target.value;
              onSshChange(raw === '' ? null : (raw as SecurityPolicyMode));
            }}
          >
            <option value="">继承</option>
            {SECURITY_MODES.map((mode) => (
              <option key={mode} value={mode}>
                {securityModeLabel(mode)}
              </option>
            ))}
          </select>
          {sshEffective && <span className="policy-effective-mini">生效：{securityModeLabel(sshEffective)}</span>}
        </label>
      )}
    </div>
  );
}

export function SecurityPolicyEffectiveText({
  effective,
  sshEffective,
}: {
  effective: SecurityPolicyModes;
  sshEffective?: SecurityPolicyMode;
}) {
  return (
    <div className="policy-effective-line">
      当前生效：无风险 {securityModeLabel(effective.none)} · 低风险 {securityModeLabel(effective.low)} · 高风险{' '}
      {securityModeLabel(effective.high)}
      {sshEffective ? ` · SSH 接管 ${securityModeLabel(sshEffective)}` : ''}
    </div>
  );
}
