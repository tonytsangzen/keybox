import { useCallback, useEffect, useRef, useState } from 'react';
import { KeyRound, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../api';
import type { HostKeyRequest } from '../types';
import { Alert, Field, Modal, Spinner, useToast } from './ui';

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

interface Props {
  unlocked: boolean;
  onChanged?: () => void;
  onPendingChange?: (count: number) => void;
}

// Global watcher for backend host-key confirmation requests. The SSH connection is held
// before authentication; approving stores the key in Keybox's known_hosts DB and lets the
// original UI/MCP call continue without exposing a host-key error to the agent.
export function SshHostKeyGate({ unlocked, onChanged, onPendingChange }: Props) {
  const toast = useToast();
  const [requests, setRequests] = useState<HostKeyRequest[]>([]);
  const [busy, setBusy] = useState<'approve' | 'deny' | null>(null);
  const handledRef = useRef<Set<string>>(new Set());
  const pendingNotifyRef = useRef(onPendingChange);
  pendingNotifyRef.current = onPendingChange;

  const applyRequests = useCallback((list: HostKeyRequest[]) => {
    setRequests(list);
    pendingNotifyRef.current?.(list.length);
  }, []);

  const poll = useCallback(async () => {
    if (!unlocked) return;
    try {
      const res = await api.listHostKeyRequests();
      applyRequests(res.requests.filter((r) => !handledRef.current.has(r.id)));
    } catch {
      /* vault may be locking; next poll reconciles */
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
      await api.approveHostKeyRequest(target.id);
      toast({
        kind: 'success',
        title: '已信任 SSH 主机密钥',
        message: `已保存到 Keybox known_hosts 数据库，连接将继续`,
      });
      onChanged?.();
      await poll();
    } catch (e) {
      handledRef.current.delete(target.id);
      toast({ kind: 'error', title: '信任失败', message: errorText(e, '请稍后重试') });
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
      await api.denyHostKeyRequest(target.id);
      toast({ kind: 'info', title: '已拒绝 SSH 主机密钥', message: '连接已中止，未发送登录凭据' });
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
      title={current.mismatch ? 'SSH 主机密钥不匹配' : '确认 SSH 主机密钥'}
      subtitle="Keybox 已建立连接并挂起认证；确认后才会保存主机密钥并继续登录，拒绝则中止连接。"
      icon={current.mismatch ? <ShieldAlert size={20} /> : <ShieldCheck size={20} />}
      width={600}
      dismissible={!busy}
      onClose={() => void deny()}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={() => void deny()} disabled={busy !== null}>
            {busy === 'deny' && <Spinner size={15} />}
            拒绝连接
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void approve()} disabled={busy !== null}>
            {busy === 'approve' ? <Spinner size={15} /> : <ShieldCheck size={15} />}
            {busy === 'approve' ? '正在保存…' : '信任并继续连接'}
          </button>
        </>
      }
    >
      <div className="form-sections">
        {current.mismatch ? (
          <Alert kind="warning">
            该主机返回的密钥与 Keybox known_hosts 数据库中已保存的记录不一致，可能存在中间人攻击。仅在确认服务器更换了主机密钥且新指纹可信时才继续。
          </Alert>
        ) : (
          <Alert kind="info">
            主机密钥将保存到 Keybox 内置 known_hosts 数据库（不读写系统 ~/.ssh/known_hosts），供后续连接自动校验。
          </Alert>
        )}
        <Field label="目标主机">
          <div className="input mono">
            {current.host_name ? `${current.host_name} · ` : ''}
            {current.username ? `${current.username}@` : ''}
            {current.hostname}:{current.port}
          </div>
        </Field>
        <Field label="密钥类型">
          <div className="input mono">
            <KeyRound size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />
            {current.key_type}
          </div>
        </Field>
        <Field label="新指纹（SHA256）">
          <div className="input mono" style={{ overflowWrap: 'anywhere' }}>{current.fingerprint}</div>
        </Field>
        {current.mismatch && current.stored_fingerprint && (
          <Field label="已保存指纹（SHA256）">
            <div className="input mono" style={{ overflowWrap: 'anywhere' }}>{current.stored_fingerprint}</div>
          </Field>
        )}
      </div>
    </Modal>
  );
}
