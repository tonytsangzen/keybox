import { useCallback, useEffect, useRef, useState } from 'react';
import { Layers, Server } from 'lucide-react';
import { api, ApiError } from '../api';
import type { HostMergeRequest } from '../types';
import { Modal, Spinner, useToast } from './ui';

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

interface Props {
  unlocked: boolean;
  onChanged?: () => void;
}

// Global watcher for same-MAC merge requests created after an SSH connection analyzes the remote host MAC.
export function HostMergeGate({ unlocked, onChanged }: Props) {
  const toast = useToast();
  const [requests, setRequests] = useState<HostMergeRequest[]>([]);
  const [busy, setBusy] = useState<'approve' | 'dismiss' | null>(null);
  const handledRef = useRef<Set<string>>(new Set());

  const poll = useCallback(async () => {
    if (!unlocked) return;
    try {
      const res = await api.listHostMergeRequests();
      setRequests(res.requests.filter((r) => !handledRef.current.has(r.id)));
    } catch {
      /* vault may be locking or UI locked; next poll reconciles */
    }
  }, [unlocked]);

  useEffect(() => {
    if (!unlocked) {
      handledRef.current.clear();
      setRequests([]);
      return;
    }
    void poll();
    const id = window.setInterval(() => {
      void poll();
    }, 1500);
    const onChangedEvent = () => {
      void poll();
    };
    window.addEventListener('keymaker:hosts-changed', onChangedEvent);
    return () => {
      window.clearInterval(id);
      window.removeEventListener('keymaker:hosts-changed', onChangedEvent);
    };
  }, [unlocked, poll]);

  const current = requests[0] ?? null;
  if (!unlocked || !current) return null;

  const finish = (id: string) => {
    handledRef.current.add(id);
    if (handledRef.current.size > 200) handledRef.current.clear();
    handledRef.current.add(id);
    setRequests((prev) => prev.filter((r) => r.id !== id));
  };

  const approve = async () => {
    if (!current || busy) return;
    const target = current;
    finish(target.id);
    setBusy('approve');
    try {
      const res = await api.approveHostMergeRequest(target.id);
      toast({
        kind: 'success',
        title: '已合并相同 MAC 地址的主机',
        message: `${target.duplicate_names.join('、')} 已合并到「${res.host.name}」，登录凭据、分组、跳板 / 端口映射 / kubeconfig 引用与备注已迁移`,
      });
      onChanged?.();
      window.dispatchEvent(new Event('keymaker:hosts-changed'));
    } catch (e) {
      handledRef.current.delete(target.id);
      toast({ kind: 'error', title: '合并主机失败', message: errorText(e, '请稍后重试') });
      void poll();
    } finally {
      setBusy(null);
    }
  };

  const dismiss = async () => {
    if (!current || busy) return;
    const target = current;
    finish(target.id);
    setBusy('dismiss');
    try {
      await api.dismissHostMergeRequest(target.id);
      toast({
        kind: 'info',
        title: '已暂不合并',
        message: `保留「${target.host_name}」与「${target.duplicate_names.join('、')}」两台主机记录；本次运行期间不再提示这组相同 MAC 主机`,
      });
      onChanged?.();
      window.dispatchEvent(new Event('keymaker:hosts-changed'));
    } catch (e) {
      handledRef.current.delete(target.id);
      toast({ kind: 'error', title: '操作失败', message: errorText(e, '请稍后重试') });
      void poll();
    } finally {
      setBusy(null);
    }
  };

  return (
    <Modal
      open
      title="发现 MAC 地址相同的主机"
      subtitle="连接主机时自动分析了远程网卡的 MAC 地址，发现与另一台主机记录相同。"
      icon={<Layers size={20} />}
      width={600}
      dismissible={!busy}
      onClose={() => void dismiss()}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={() => void dismiss()} disabled={busy !== null}>
            {busy === 'dismiss' && <Spinner size={15} />}
            暂不合并
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void approve()} disabled={busy !== null}>
            {busy === 'approve' ? <Spinner size={15} /> : <Layers size={15} />}
            {busy === 'approve' ? '正在合并…' : '合并主机'}
          </button>
        </>
      }
    >
      <div className="host-merge-prompt">
        <div className="host-merge-hosts">
          <div className="host-merge-host">
            <Server size={16} />
            <div>
              <span>当前连接的主机（合并后保留）</span>
              <strong>{current.host_name}</strong>
            </div>
          </div>
          <div className="host-merge-host is-duplicate">
            <Server size={16} />
            <div>
              <span>相同 MAC 的已有主机（合并后移除）</span>
              <strong>{current.duplicate_names.join('、')}</strong>
            </div>
          </div>
        </div>
        <div className="host-merge-mac">
          MAC 地址：<code className="mono">{current.mac_address}</code>
        </div>
        <p>
          合并后将保留当前连接的主机「{current.host_name}」，并把「{current.duplicate_names.join('、')}」缺失的登录凭据、sudo
          密码、分组、跳板机 / 端口映射 / kubeconfig 引用与备注合并过来，同时删除重复的主机条目。选择「暂不合并」会保留两台主机，本次运行期间不再提示这组主机。
        </p>
      </div>
    </Modal>
  );
}
