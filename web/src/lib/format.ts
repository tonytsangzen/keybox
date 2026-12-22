import type { KeyConfigBindInfo, KeyInfo, KeyStatus } from '../types';

function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

export function formatDateTime(ts: number): string {
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

export function formatDate(ts: number): string {
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
}

export function formatClock(ts: number): string {
  const d = new Date(ts * 1000);
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

export function relativeTime(ts: number, now: number): string {
  const diff = now - ts;
  if (diff < 0) return formatDateTime(ts);
  if (diff < 45) return '刚刚';
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  if (diff < 86400 * 7) return `${Math.floor(diff / 86400)} 天前`;
  return formatDateTime(ts);
}

export function formatCountdown(totalSeconds: number): string {
  if (totalSeconds <= 0) return '00:00';
  const s = Math.floor(totalSeconds);
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600);
  const minutes = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  if (days > 0) return `${days} 天 ${pad2(hours)}:${pad2(minutes)}:${pad2(secs)}`;
  if (hours > 0) return `${pad2(hours)}:${pad2(minutes)}:${pad2(secs)}`;
  return `${pad2(minutes)}:${pad2(secs)}`;
}

export function formatTtl(seconds: number): string {
  const s = Math.max(1, Math.round(seconds));
  if (s < 60) return `${s} 秒`;
  if (s < 3600) return `${Math.round(s / 60)} 分钟`;
  if (s < 86400) {
    const h = s / 3600;
    return `${Number.isInteger(h) ? h : h.toFixed(1)} 小时`;
  }
  const d = s / 86400;
  return `${Number.isInteger(d) ? d : d.toFixed(1)} 天`;
}

export function shortFingerprint(fp: string): string {
  const body = fp.startsWith('SHA256:') ? fp.slice(7) : fp;
  if (body.length <= 20) return fp;
  return `SHA256:${body.slice(0, 9)}…${body.slice(-7)}`;
}

export function splitPublicKey(publicKey: string): { type: string; blob: string } {
  const [type = '', blob = ''] = publicKey.trim().split(/\s+/);
  return { type, blob };
}

export function algoFamily(typeId: string): 'ed' | 'rsa' | 'ec' {
  if (typeId === 'ed25519') return 'ed';
  if (typeId.startsWith('rsa')) return 'rsa';
  return 'ec';
}

export function algoBadge(typeId: string): string {
  const family = algoFamily(typeId);
  if (family === 'ed') return 'ED';
  if (family === 'rsa') return 'RSA';
  return 'EC';
}

export function keyStatusLabel(status: KeyStatus): string {
  switch (status) {
    case 'active':
      return '活跃';
    case 'expired':
      return '已过期';
    case 'revoked':
      return '已撤销';
    case 'rotated':
      return '已轮换';
    default:
      return status;
  }
}

export function slugify(input: string, maxLength = 24): string {
  let out = '';
  for (const ch of input.toLowerCase()) {
    if (/[a-z0-9]/.test(ch)) out += ch;
    else if (out && !out.endsWith('_')) out += '_';
    if (out.length >= maxLength) break;
  }
  out = out.replace(/_+$/g, '');
  return out || 'key';
}

export function suggestExportName(key: KeyInfo): string {
  const algo = key.type_id === 'ed25519' ? 'ed25519' : key.type_id.startsWith('rsa') ? 'rsa' : 'ecdsa';
  return `id_${algo}_${slugify(key.name)}`;
}

export function basename(path: string): string {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

export function daysBetween(from: number, to: number): number {
  return Math.ceil((to - from) / 86400);
}

export function keyRemaining(key: KeyInfo, now: number): number | null {
  if (key.expires_at == null) return null;
  return key.expires_at - now;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function configBindSummary(config?: KeyConfigBindInfo | null): string {
  if (!config || config.entries.length === 0) return '';
  const labels: Record<string, string> = { added: '新增', updated: '更新', unchanged: '已绑定' };
  const changed = config.entries.some((e) => e.action !== 'unchanged');
  const names = config.entries.map((e) => `${e.alias}（${labels[e.action] ?? e.action}）`).join('、');
  return `${changed ? '已更新 ~/.ssh/config：' : '~/.ssh/config 已绑定：'}${names}`;
}
