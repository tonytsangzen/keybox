import { Bot, ShieldAlert, ShieldCheck, TriangleAlert } from 'lucide-react';
import type { AiReviewAssessment } from '../types';
import { cx } from './ui';

function verdictMeta(review: AiReviewAssessment): { label: string; tone: string; icon: typeof ShieldCheck } {
  if (review.status === 'error') return { label: 'AI 预审核失败', tone: 'warn', icon: TriangleAlert };
  if (review.verdict === 'block' || review.risk_level === 'high') {
    return { label: review.verdict === 'block' ? 'AI 建议阻止' : 'AI 高风险', tone: 'danger', icon: ShieldAlert };
  }
  if (review.verdict === 'warn') return { label: 'AI 需注意', tone: 'warn', icon: TriangleAlert };
  if (review.verdict === 'allow') return { label: 'AI 预审核通过', tone: 'moss', icon: ShieldCheck };
  return { label: 'AI 未预审核', tone: 'muted', icon: Bot };
}

function riskLabel(level?: string): string {
  if (level === 'high') return '高风险';
  if (level === 'low' || level === 'medium') return '低风险';
  if (level === 'none') return '无风险';
  return '';
}

export function AiReviewPanel({ review, compact = false }: { review?: AiReviewAssessment | null; compact?: boolean }) {
  if (!review || review.verdict === 'skipped' || review.status === 'skipped') return null;
  const meta = verdictMeta(review);
  const Icon = meta.icon;
  const reasons = review.reasons ?? [];
  const levelText = riskLabel(review.risk_level);
  return (
    <div className={cx('ai-review-panel', `ai-review-${meta.tone}`, compact && 'ai-review-compact')}>
      <div className="ai-review-head">
        <span className="ai-review-label">
          <Icon size={compact ? 12 : 15} /> {meta.label}
        </span>
        {levelText && <span className="ai-review-risk">{levelText}</span>}
        {review.model && <span className="ai-review-model" title="用于预审核的模型">{review.model}</span>}
        {typeof review.latency_ms === 'number' && review.latency_ms > 0 && (
          <span className="ai-review-latency mono">{review.latency_ms} ms</span>
        )}
      </div>
      {review.summary && <div className="ai-review-summary">{review.summary}</div>}
      {!compact && reasons.length > 0 && (
        <ul className="ai-review-reasons">
          {reasons.map((r, idx) => (
            <li key={idx}>{r}</li>
          ))}
        </ul>
      )}
      {compact && reasons.length > 0 && (
        <div className="ai-review-reasons-inline">{reasons.slice(0, 2).join('；')}</div>
      )}
    </div>
  );
}

export function AiReviewTag({ review }: { review?: AiReviewAssessment | null }) {
  if (!review || review.verdict === 'skipped' || review.status === 'skipped') return null;
  const meta = verdictMeta(review);
  return (
    <span className={cx('ai-review-tag', `tone-${meta.tone}`)} title={review.summary || meta.label}>
      <Bot size={11} /> {meta.label}
    </span>
  );
}
