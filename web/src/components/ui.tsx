import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type ReactNode,
} from 'react';
import { createPortal } from 'react-dom';
import {
  Check,
  CircleCheck,
  CircleX,
  Copy,
  Eye,
  EyeOff,
  Info,
  LoaderCircle,
  TriangleAlert,
  X,
} from 'lucide-react';
import type { KeyStatus } from '../types';
import { algoBadge, algoFamily, keyStatusLabel } from '../lib/format';

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(' ');
}

export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to legacy path */
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Toast
// ---------------------------------------------------------------------------

export type ToastKind = 'success' | 'error' | 'info' | 'warning';

interface ToastItem {
  id: number;
  kind: ToastKind;
  title: string;
  message?: string;
}

const ToastContext = createContext<((toast: Omit<ToastItem, 'id'>) => void) | null>(null);

export function useToast() {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used within ToastProvider');
  return ctx;
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const nextId = useRef(1);
  const remove = useCallback((id: number) => setToasts((list) => list.filter((t) => t.id !== id)), []);
  const push = useCallback(
    (toast: Omit<ToastItem, 'id'>) => {
      const id = nextId.current++;
      setToasts((list) => [...list.slice(-3), { ...toast, id }]);
      window.setTimeout(() => remove(id), toast.kind === 'error' ? 6500 : 4500);
    },
    [remove],
  );
  return (
    <ToastContext.Provider value={push}>
      {children}
      {createPortal(
        <div className="toast-stack" role="status" aria-live="polite">
          {toasts.map((t) => (
            <div key={t.id} className={cx('toast', `toast-${t.kind}`)}>
              <span className="toast-icon">
                {t.kind === 'success' && <CircleCheck size={18} />}
                {t.kind === 'error' && <CircleX size={18} />}
                {t.kind === 'warning' && <TriangleAlert size={18} />}
                {t.kind === 'info' && <Info size={18} />}
              </span>
              <div className="toast-body">
                <div className="toast-title">{t.title}</div>
                {t.message && <div className="toast-message">{t.message}</div>}
              </div>
              <button className="toast-close" aria-label="关闭提示" onClick={() => remove(t.id)}>
                <X size={14} />
              </button>
            </div>
          ))}
        </div>,
        document.body,
      )}
    </ToastContext.Provider>
  );
}

// ---------------------------------------------------------------------------
// Small primitives
// ---------------------------------------------------------------------------

export function Spinner({ size = 16 }: { size?: number }) {
  return <LoaderCircle size={size} className="spin" aria-hidden />;
}

interface CopyButtonProps {
  text: string;
  label?: string;
  className?: string;
  title?: string;
  toastText?: string;
}

export function CopyButton({ text, label, className, title, toastText }: CopyButtonProps) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | null>(null);
  const toast = useToast();
  useEffect(() => () => { if (timer.current) window.clearTimeout(timer.current); }, []);
  const onCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    const ok = await copyText(text);
    if (ok) {
      setCopied(true);
      if (timer.current) window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setCopied(false), 1600);
      if (toastText) toast({ kind: 'success', title: toastText });
    } else {
      toast({ kind: 'error', title: '复制失败', message: '请手动选择文本后复制' });
    }
  };
  return (
    <button
      type="button"
      className={cx('copy-btn', label ? 'copy-btn-labeled' : 'icon-btn', className)}
      onClick={onCopy}
      title={title ?? '复制'}
      aria-label={title ?? '复制'}
    >
      {copied ? <Check size={14} /> : <Copy size={14} />}
      {label && <span>{copied ? '已复制' : label}</span>}
    </button>
  );
}

interface PasswordInputProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  autoFocus?: boolean;
  autoComplete?: string;
  name?: string;
  onEnter?: () => void;
  size?: 'md' | 'lg';
  disabled?: boolean;
  ariaLabel?: string;
}

export function PasswordInput({
  value,
  onChange,
  placeholder,
  autoFocus,
  autoComplete,
  name,
  onEnter,
  size = 'md',
  disabled,
  ariaLabel,
}: PasswordInputProps) {
  const [visible, setVisible] = useState(false);
  return (
    <div className={cx('password-wrap', size === 'lg' && 'password-wrap-lg')}>
      <input
        className={cx('input', size === 'lg' && 'input-lg')}
        type={visible ? 'text' : 'password'}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' && onEnter) onEnter();
        }}
        placeholder={placeholder}
        autoFocus={autoFocus}
        autoComplete={autoComplete}
        name={name}
        disabled={disabled}
        spellCheck={false}
        aria-label={ariaLabel ?? placeholder}
      />
      <button
        type="button"
        className="password-eye"
        onClick={() => setVisible((v) => !v)}
        aria-label={visible ? '隐藏内容' : '显示内容'}
        title={visible ? '隐藏' : '显示'}
        tabIndex={-1}
      >
        {visible ? <EyeOff size={17} /> : <Eye size={17} />}
      </button>
    </div>
  );
}

interface FieldProps {
  label: ReactNode;
  hint?: ReactNode;
  error?: ReactNode;
  help?: ReactNode;
  children: ReactNode;
  optional?: boolean;
  className?: string;
}

export function Field({ label, hint, error, help, children, optional, className }: FieldProps) {
  return (
    <label className={cx('field', className)}>
      <span className="field-label">
        <span className="field-label-text">
          {label}
          {optional && <span className="field-optional">可选</span>}
        </span>
        {help && <HelpTip label={typeof label === 'string' ? `关于${label}` : '字段说明'}>{help}</HelpTip>}
      </span>
      {children}
      {error ? <span className="field-error">{error}</span> : hint ? <span className="field-hint">{hint}</span> : null}
    </label>
  );
}

interface HelpTipProps {
  children: ReactNode;
  label?: string;
  className?: string;
}

export function HelpTip({ children, label = '查看说明', className }: HelpTipProps) {
  const [open, setOpen] = useState(false);
  const [hovered, setHovered] = useState(false);
  const [pos, setPos] = useState<{ left: number; width: number; top?: number; bottom?: number }>({ left: 0, width: 320 });
  const wrapRef = useRef<HTMLSpanElement | null>(null);
  const popRef = useRef<HTMLSpanElement | null>(null);
  const hideTimer = useRef<number | null>(null);
  const visible = open || hovered;

  const place = useCallback(() => {
    const rect = wrapRef.current?.getBoundingClientRect();
    if (!rect) return;
    const width = Math.min(340, window.innerWidth - 16);
    const left = Math.max(8, Math.min(rect.right - width, window.innerWidth - width - 8));
    const above = rect.bottom + 220 > window.innerHeight && rect.top > window.innerHeight / 2;
    setPos(above ? { left, width, bottom: window.innerHeight - rect.top + 5 } : { left, width, top: rect.bottom + 5 });
  }, []);

  const cancelHide = useCallback(() => {
    if (hideTimer.current !== null) {
      window.clearTimeout(hideTimer.current);
      hideTimer.current = null;
    }
  }, []);

  const scheduleHide = useCallback(() => {
    cancelHide();
    hideTimer.current = window.setTimeout(() => {
      hideTimer.current = null;
      setHovered(false);
    }, 140);
  }, [cancelHide]);

  useEffect(() => () => cancelHide(), [cancelHide]);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node;
      if (wrapRef.current?.contains(target) || popRef.current?.contains(target)) return;
      setOpen(false);
      setHovered(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
        setHovered(false);
      }
    };
    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  useEffect(() => {
    if (!visible) return;
    place();
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    return () => {
      window.removeEventListener('resize', place);
      window.removeEventListener('scroll', place, true);
    };
  }, [visible, place]);

  return (
    <span
      ref={wrapRef}
      className={cx('help-tip', visible && 'is-open', className)}
      onMouseEnter={() => {
        cancelHide();
        place();
        setHovered(true);
      }}
      onMouseLeave={scheduleHide}
    >
      <button
        type="button"
        className="help-tip-btn"
        aria-label={label}
        aria-expanded={open}
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          place();
          setOpen((v) => !v);
        }}
        onMouseDown={(e) => e.preventDefault()}
      >
        ?
      </button>
      {visible &&
        createPortal(
          <span
            ref={popRef}
            className="help-tip-popover"
            role="tooltip"
            style={{ left: pos.left, width: pos.width, top: pos.top, bottom: pos.bottom }}
            onMouseEnter={() => {
              cancelHide();
              setHovered(true);
            }}
            onMouseLeave={scheduleHide}
          >
            <span className="help-tip-card">{children}</span>
          </span>,
          document.body,
        )}
    </span>
  );
}

export interface SegmentOption<T extends string> {
  value: T;
  label: ReactNode;
}

interface SegmentedProps<T extends string> {
  options: SegmentOption<T>[];
  value: T;
  onChange: (value: T) => void;
  ariaLabel?: string;
}

export function Segmented<T extends string>({ options, value, onChange, ariaLabel }: SegmentedProps<T>) {
  return (
    <div className="segmented" role="radiogroup" aria-label={ariaLabel}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={o.value === value}
          className={cx('segment', o.value === value && 'segment-active')}
          onClick={() => onChange(o.value)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

interface ToggleProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: ReactNode;
  description?: ReactNode;
  help?: ReactNode;
  disabled?: boolean;
}

export function Toggle({ checked, onChange, label, description, help, disabled }: ToggleProps) {
  const flip = () => {
    if (!disabled) onChange(!checked);
  };
  return (
    <div className={cx('toggle-row', disabled && 'is-disabled')}>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={typeof label === 'string' ? label : undefined}
        disabled={disabled}
        className={cx('toggle', checked && 'toggle-on')}
        onClick={flip}
      >
        <span className="toggle-knob" />
      </button>
      {(label || description) && (
        <span className="toggle-text" onClick={flip}>
          {label && <span className="toggle-label">{label}</span>}
          {description && <span className="toggle-desc">{description}</span>}
        </span>
      )}
      {help && <HelpTip label="查看开关说明">{help}</HelpTip>}
    </div>
  );
}

interface AlertProps {
  kind: 'error' | 'warning' | 'success' | 'info';
  children: ReactNode;
  action?: ReactNode;
  className?: string;
}

export function Alert({ kind, children, action, className }: AlertProps) {
  return (
    <div className={cx('alert', `alert-${kind}`, className)} role={kind === 'error' ? 'alert' : undefined}>
      <span className="alert-icon">
        {kind === 'error' && <CircleX size={17} />}
        {kind === 'warning' && <TriangleAlert size={17} />}
        {kind === 'success' && <CircleCheck size={17} />}
        {kind === 'info' && <Info size={17} />}
      </span>
      <div className="alert-content">{children}</div>
      {action && <div className="alert-action">{action}</div>}
    </div>
  );
}

export function AlgoTile({ typeId, size = 'md' }: { typeId: string; size?: 'sm' | 'md' | 'lg' }) {
  return (
    <span className={cx('algo-tile', `algo-${algoFamily(typeId)}`, `algo-tile-${size}`)} aria-hidden>
      {algoBadge(typeId)}
    </span>
  );
}

export function StatusPill({ status }: { status: KeyStatus }) {
  return <span className={cx('pill', `pill-${status}`)}>{keyStatusLabel(status)}</span>;
}

interface IconButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  label: string;
  variant?: 'default' | 'danger' | 'ghost';
}

export function IconButton({ label, variant = 'default', className, children, ...rest }: IconButtonProps) {
  return (
    <button
      type="button"
      className={cx('icon-btn', variant === 'danger' && 'icon-btn-danger', variant === 'ghost' && 'icon-btn-ghost', className)}
      title={label}
      aria-label={label}
      {...rest}
    >
      {children}
    </button>
  );
}

interface EmptyStateProps {
  icon: ReactNode;
  title: string;
  description?: ReactNode;
  action?: ReactNode;
  compact?: boolean;
}

export function EmptyState({ icon, title, description, action, compact }: EmptyStateProps) {
  return (
    <div className={cx('empty-state', compact && 'empty-state-compact')}>
      <div className="empty-icon">{icon}</div>
      <div className="empty-title">{title}</div>
      {description && <div className="empty-desc">{description}</div>}
      {action && <div className="empty-action">{action}</div>}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Modal / Drawer / Confirm
// ---------------------------------------------------------------------------

interface ModalProps {
  open: boolean;
  title: ReactNode;
  subtitle?: ReactNode;
  icon?: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
  dismissible?: boolean;
  tone?: 'default' | 'danger';
}

export function Modal({ open, title, subtitle, icon, onClose, children, footer, width = 580, dismissible = true, tone = 'default' }: ModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && dismissible) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, dismissible, onClose]);

  if (!open) return null;
  return createPortal(
    <div
      className="modal-overlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && dismissible) onClose();
      }}
    >
      <div className={cx('modal', tone === 'danger' && 'modal-danger')} style={{ width: `min(${width}px, 94vw)` }} role="dialog" aria-modal="true">
        <div className="modal-head">
          {icon && <div className="modal-head-icon">{icon}</div>}
          <div className="modal-head-text">
            <h2 className="modal-title">{title}</h2>
            {subtitle && <div className="modal-subtitle">{subtitle}</div>}
          </div>
          <button type="button" className="icon-btn modal-close" onClick={onClose} disabled={!dismissible} aria-label="关闭">
            <X size={18} />
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>,
    document.body,
  );
}

interface DrawerProps {
  open: boolean;
  onClose: () => void;
  children: ReactNode;
  label?: string;
}

export function Drawer({ open, onClose, children, label }: DrawerProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
  if (!open) return null;
  return createPortal(
    <div
      className="drawer-overlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside className="drawer-panel" role="dialog" aria-modal="true" aria-label={label}>
        {children}
      </aside>
    </div>,
    document.body,
  );
}

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  message: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onClose: () => void;
  icon?: ReactNode;
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = '确认',
  cancelLabel = '取消',
  danger,
  busy,
  onConfirm,
  onClose,
  icon,
}: ConfirmDialogProps) {
  return (
    <Modal
      open={open}
      title={title}
      icon={icon}
      onClose={onClose}
      width={460}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
            {cancelLabel}
          </button>
          <button type="button" className={cx('btn', danger ? 'btn-danger' : 'btn-primary')} onClick={onConfirm} disabled={busy}>
            {busy && <Spinner size={15} />}
            {confirmLabel}
          </button>
        </>
      }
    >
      <div className="confirm-message">{message}</div>
    </Modal>
  );
}
