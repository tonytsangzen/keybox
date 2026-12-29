import { useCallback, useEffect, useRef, useState } from 'react';

interface BiometricRectOptions {
  x: number;
  y: number;
  width: number;
  height: number;
  reason: string;
}

interface BiometricBridgeResult {
  ok: boolean;
  cancelled: boolean;
  error: string;
  attestation: string;
}

declare global {
  interface Window {
    __kmBiometricStart?: (options: BiometricRectOptions) => Promise<BiometricBridgeResult>;
    __kmBiometricReposition?: (options: BiometricRectOptions) => Promise<null>;
    __kmBiometricCancel?: () => Promise<null>;
  }
}

export type EmbeddedBiometricStatus = 'idle' | 'scanning' | 'verifying' | 'error';

export function useEmbeddedBiometric(options: {
  enabled: boolean;
  reason: string;
  onVerified: (attestation: string) => Promise<void>;
}) {
  const { enabled, reason, onVerified } = options;
  const slotRef = useRef<HTMLDivElement | null>(null);
  const onVerifiedRef = useRef(onVerified);
  onVerifiedRef.current = onVerified;
  const [available, setAvailable] = useState(false);
  const [status, setStatus] = useState<EmbeddedBiometricStatus>('idle');
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);
  const statusRef = useRef(status);
  statusRef.current = status;

  useEffect(() => {
    setAvailable(typeof window !== 'undefined' && typeof window.__kmBiometricStart === 'function');
  }, []);

  useEffect(() => {
    if (!enabled || !available) return;
    const restartOnForeground = () => {
      if (document.visibilityState !== 'visible') return;
      if (statusRef.current === 'verifying') return;
      setAttempt((n) => n + 1);
    };
    window.addEventListener('focus', restartOnForeground);
    window.addEventListener('pageshow', restartOnForeground);
    document.addEventListener('visibilitychange', restartOnForeground);
    return () => {
      window.removeEventListener('focus', restartOnForeground);
      window.removeEventListener('pageshow', restartOnForeground);
      document.removeEventListener('visibilitychange', restartOnForeground);
    };
  }, [enabled, available]);

  useEffect(() => {
    if (!enabled || !available || typeof window.__kmBiometricStart !== 'function') {
      setStatus('idle');
      return;
    }
    let cancelled = false;
    let raf = 0;
    let positionRaf = 0;
    let lastPositionKey = '';
    let observer: ResizeObserver | null = null;
    setStatus('scanning');
    setError('');

    const rectOptions = (): BiometricRectOptions | null => {
      const el = slotRef.current;
      if (!el || typeof window.__kmBiometricStart !== 'function') return null;
      const rect = el.getBoundingClientRect();
      if (rect.width < 1 || rect.height < 1) return null;
      return { x: rect.left, y: rect.top, width: rect.width, height: rect.height, reason };
    };

    const start = () => {
      if (cancelled) return;
      const optionsForBridge = rectOptions();
      if (!optionsForBridge || !window.__kmBiometricStart) {
        raf = requestAnimationFrame(start);
        return;
      }
      const pending = window.__kmBiometricStart(optionsForBridge);
      // The native view now exists; force the next tracking frame to re-sync it with the
      // current slot position (the form may still be animating or re-centering).
      lastPositionKey = '';
      void pending
        .then(async (result) => {
          if (cancelled) return;
          if (result.ok && result.attestation) {
            setStatus('verifying');
            try {
              await onVerifiedRef.current(result.attestation);
              if (!cancelled) setStatus('idle');
            } catch (e) {
              if (!cancelled) {
                setStatus('error');
                setError(e instanceof Error ? e.message : '指纹解锁失败，请重试');
              }
            }
            return;
          }
          if (result.cancelled) {
            if (!cancelled) setStatus('idle');
            return;
          }
          if (!cancelled) {
            setStatus('error');
            setError(result.error || '指纹验证失败，请重试');
          }
        })
        .catch((e) => {
          if (!cancelled) {
            setStatus('error');
            setError(e instanceof Error ? e.message : '内嵌指纹验证不可用');
          }
        });
    };

    const syncPosition = (force: boolean) => {
      const optionsForBridge = rectOptions();
      if (!optionsForBridge) return;
      const key = `${optionsForBridge.x.toFixed(2)},${optionsForBridge.y.toFixed(2)},${optionsForBridge.width.toFixed(2)},${optionsForBridge.height.toFixed(2)}`;
      if (!force && key === lastPositionKey) return;
      lastPositionKey = key;
      void window.__kmBiometricReposition?.(optionsForBridge);
    };

    const reposition = () => syncPosition(false);

    const trackPosition = () => {
      if (cancelled) return;
      syncPosition(false);
      positionRaf = requestAnimationFrame(trackPosition);
    };

    raf = requestAnimationFrame(start);
    positionRaf = requestAnimationFrame(trackPosition);
    if (slotRef.current && typeof ResizeObserver !== 'undefined') {
      observer = new ResizeObserver(reposition);
      observer.observe(slotRef.current);
    }
    window.addEventListener('resize', reposition);
    window.addEventListener('scroll', reposition, true);
    return () => {
      cancelled = true;
      cancelAnimationFrame(raf);
      cancelAnimationFrame(positionRaf);
      observer?.disconnect();
      window.removeEventListener('resize', reposition);
      window.removeEventListener('scroll', reposition, true);
      void window.__kmBiometricCancel?.();
    };
  }, [enabled, available, reason, attempt]);

  const retry = useCallback(() => {
    if (available) setAttempt((n) => n + 1);
  }, [available]);

  const cancel = useCallback(() => {
    void window.__kmBiometricCancel?.();
    setStatus('idle');
  }, []);

  return { slotRef, available, status, error, retry, cancel };
}
