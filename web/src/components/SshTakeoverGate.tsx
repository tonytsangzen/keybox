import { useCallback, useEffect, useRef, useState } from 'react';
import { KeyRound, ShieldCheck, SquareTerminal } from 'lucide-react';
import { api, ApiError } from '../api';
import type { SshTakeoverRequest } from '../types';
import { Alert, Field, Modal, Spinner, useToast } from './ui';

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

interface Props {
  unlocked: boolean;
  onChanged?: () => void;
  onPendingChange?: (count: number) => void;
}

// Global watcher for system ssh takeover requests. The first credential use of a host in a
// terminal session asks for confirmation; later requests from the same terminal session are
// auto-approved by the server and never appear here.
export function SshTakeoverGate({ unlocked, onChanged, onPendingChange }: Props) {
  const toast = useToast();
  const [requests, setRequests] = useState<SshTakeoverRequest[]>([]);
  const [busy, setBusy] = useState<'approve' | 'deny' | null>(null);
  const handledRef = useRef<Set<string>>(new Set());
  const pendingNotifyRef = useRef(onPendingChange);
  pendingNotifyRef.current = onPendingChange;

  const applyRequests = useCallback((list: SshTakeoverRequest[]) => {
    setRequests(list);
    pendingNotifyRef.current?.(list.length);
  }, []);

  const poll = useCallback(async () => {
    if (!unlocked) return;
    try {
      const res = await api.listSshTakeoverRequests();
      applyRequests(res.requests.filter((r) => !handledRef.current.has(r.id)));
    } catch {
      /* vault may be locking or UI locked; next poll reconciles */
    }
  }, [unlocked, applyRequests]);

  useEffect(() => {
    if (!unlocked) {
      handledRef.current.clear();
      applyRequests([]);
      return;
    }
    void poll();
    const id = window.setInterval(() => {
      void poll();
    }, 1000);
    return () => window.clearInterval(id);
  }, [unlocked, poll, applyRequests]);

  useEffect(() => {
    return () => pendingNotifyRef.current?.(0);
  }, []);

  const current = !busy ? requests[0] ?? null : null;

  if (!unlocked || !current) return null;

  const finish = (id: string) => {
    handledRef.current.add(id);
    if (handledRef.current.size > 200) handledRef.current.clear();
    handledRef.current.add(id);
    setRequests((prev) => prev.filter((r) => r.id !== id));
    pendingNotifyRef.current?.(Math.max(0, requests.length - 1));
  };

  const approve = async () => {
    if (!current || busy) return;
    const target = current;
    finish(target.id);
    setBusy('approve');
    try {
      await api.approveSshTakeoverRequest(target.id);
      toast({
        kind: 'success',
        title: '已允许系统 ssh 接管',
        message: `主机「${target.host_name}」已在本终端会话内放行，后续连接将自动使用 Keybox 中的${target.auth_label}`,
      });
      onChanged?.();
      await poll();
    } catch (e) {
      handledRef.current.delete(target.id);
      toast({ kind: 'error', title: '确认失败', message: errorText(e, '请稍后重试') });
      await poll();
    } finally {
      setBusy(null);
    }
  };

  const deny = async () => {
    if (!current || busy) return;
    const target = current;
    finish(target.id);
    setBusy('deny');
    try {
      await api.denySshTakeoverRequest(target.id);
      toast({ kind: 'info', title: '已拒绝系统 ssh 接管请求', message: `主机「${target.host_name}」未放行，认证不会继续` });
      onChanged?.();
      await poll();
    } catch (e) {
      handledRef.current.delete(target.id);
      toast({ kind: 'error', title: '拒绝失败', message: errorText(e, '请稍后重试') });
      await poll();
    } finally {
      setBusy(null);
    }
  };

  return (
    <Modal
      open
      title="确认系统 ssh 接管主机"
      subtitle="系统 ssh 正在请求 Keybox 在安全区域内解密凭据完成认证；确认后在此终端会话内自动放行该主机。"
      icon={<ShieldCheck size={20} />}
      width={600}
      dismissible={!busy}
      onClose={() => void deny()}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={() => void deny()} disabled={busy !== null}>
            {busy === 'deny' && <Spinner size={15} />}
            拒绝
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void approve()} disabled={busy !== null}>
            {busy === 'approve' ? <Spinner size={15} /> : <SquareTerminal size={15} />}
            {busy === 'approve' ? '正在放行…' : '允许本次终端会话'}
          </button>
        </>
      }
    >
      <div className="form-sections">
        <Alert kind="info">
          私钥与登录密码只在 Keybox 进程内存中解密用于本次认证，使用后立即清零销毁；不会写入 ssh config 或临时文件。确认后，此终端会话内该主机的后续请求将自动放行。
        </Alert>
        <Field label="目标主机">
          <div className="input mono">
            {current.host_name} · {current.username}@{current.hostname}:{current.port}
          </div>
        </Field>
        <Field label="认证方式">
          <div className="input">
            {current.auth_type === 'key' ? (
              <>
                <KeyRound size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />
                {current.auth_label}
                {current.key_name ? ` · 密钥「${current.key_name}」` : ''}
                {current.key_fingerprint ? ` · ${current.key_fingerprint}` : ''}
              </>
            ) : (
              current.auth_label
            )}
          </div>
        </Field>
        <Field label="请求动作">
          <div className="input">
            {current.action}
            {current.process_name ? ` · 请求进程 ${current.process_name} (pid ${current.peer_pid})` : ''}
          </div>
        </Field>
        <Field label="终端会话">
          <div className="input">{current.session_label}</div>
        </Field>
      </div>
    </Modal>
  );
}
