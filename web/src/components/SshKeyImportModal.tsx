import { useEffect, useState } from 'react';
import { CircleCheck, FolderOpen, KeyRound, LockKeyhole, RefreshCw, Upload } from 'lucide-react';
import { api, ApiError } from '../api';
import type { ScanCandidate, ScanResult } from '../types';
import {
  AlgoTile,
  Alert,
  CopyButton,
  EmptyState,
  Field,
  Modal,
  PasswordInput,
  Spinner,
  useToast,
} from './ui';
import { shortFingerprint } from '../lib/format';

interface Props {
  open: boolean;
  scan: ScanResult | null;
  sshDir: string;
  scanning: boolean;
  onClose: () => void;
  onRescan: () => Promise<void>;
  onRefresh: () => Promise<void>;
  onOpenKey: (id: number) => void;
}

export function SshKeyImportModal({ open, scan, sshDir, scanning, onClose, onRescan, onRefresh, onOpenKey }: Props) {
  const toast = useToast();
  const candidates = scan?.candidates ?? [];
  const importable = candidates.filter((c) => !c.imported);
  const importedCount = candidates.filter((c) => c.imported).length;
  const encryptedCount = candidates.filter((c) => c.encrypted).length;

  const [importTarget, setImportTarget] = useState<ScanCandidate | null>(null);
  const [importPass, setImportPass] = useState('');
  const [importBusy, setImportBusy] = useState(false);
  const [importError, setImportError] = useState('');
  const [importAllBusy, setImportAllBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setImportTarget(null);
    setImportPass('');
    setImportError('');
    void onRescan();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const startImport = (c: ScanCandidate) => {
    if (c.encrypted) {
      setImportTarget(c);
      setImportPass('');
      setImportError('');
      return;
    }
    void (async () => {
      try {
        const res = await api.importKeys({ paths: [c.path] });
        if (res.imported.length) {
          toast({ kind: 'success', title: '密钥已导入', message: `${c.filename} · ${c.fingerprint}` });
          await onRefresh();
        } else {
          toast({ kind: 'error', title: '无法导入', message: res.skipped[0]?.message ?? '未知原因' });
        }
      } catch (e) {
        toast({ kind: 'error', title: '导入失败', message: e instanceof ApiError ? e.message : '请稍后重试' });
      }
    })();
  };

  const submitImport = async () => {
    if (!importTarget || importBusy) return;
    setImportBusy(true);
    setImportError('');
    try {
      const res = await api.importKeys({
        paths: [importTarget.path],
        passphrases: importPass ? { [importTarget.path]: importPass } : undefined,
      });
      if (res.imported.length) {
        const imported = res.imported[0];
        const verified = Boolean(importPass) && imported.passphrase_known;
        toast({
          kind: 'success',
          title: '密钥已导入',
          message: verified ? '口令验证通过，已使用主密码加密保存' : '口令尚未验证，可稍后在密钥详情中验证并保存',
        });
        await onRefresh();
        setImportTarget(null);
      } else {
        setImportError(res.skipped[0]?.message ?? '导入失败');
      }
    } catch (e) {
      setImportError(e instanceof ApiError ? e.message : '导入失败');
    } finally {
      setImportBusy(false);
    }
  };

  const importAll = async () => {
    if (!importable.length || importAllBusy) return;
    setImportAllBusy(true);
    try {
      const res = await api.importKeys({ paths: importable.map((c) => c.path) });
      await onRefresh();
      if (res.imported.length) {
        const unverified = res.imported.filter((k) => k.has_passphrase && !k.passphrase_known).length;
        const parts: string[] = [];
        if (unverified > 0) parts.push(`${unverified} 把加密密钥尚未验证口令，可在密钥详情中验证保存`);
        if (res.skipped.length > 0) parts.push(`跳过 ${res.skipped.length} 个：${res.skipped[0].message}`);
        toast({
          kind: res.skipped.length > 0 ? 'warning' : 'success',
          title: `已导入 ${res.imported.length} 把密钥`,
          message: parts.join('；') || undefined,
        });
      } else {
        toast({ kind: 'error', title: '没有导入任何密钥', message: res.skipped[0]?.message ?? '请检查 ~/.ssh 中的文件' });
      }
    } catch (e) {
      toast({ kind: 'error', title: '批量导入失败', message: e instanceof ApiError ? e.message : '请稍后重试' });
    } finally {
      setImportAllBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      title={importTarget ? '导入加密密钥' : '从 ~/.ssh 导入密钥'}
      subtitle={
        importTarget
          ? `${importTarget.filename} · ${importTarget.type_label} · ${importTarget.fingerprint}`
          : `扫描 ${sshDir} 中的 OpenSSH / PEM 私钥并导入保险库；不会修改 config、known_hosts 等文件。`
      }
      icon={importTarget ? <LockKeyhole size={20} /> : <KeyRound size={20} />}
      onClose={() => {
        if (importBusy) return;
        if (importTarget) setImportTarget(null);
        else onClose();
      }}
      width={720}
      dismissible={!importBusy}
      footer={
        importTarget ? (
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setImportTarget(null)} disabled={importBusy}>
              返回列表
            </button>
            <button type="button" className="btn btn-primary" onClick={() => void submitImport()} disabled={importBusy}>
              {importBusy ? <Spinner size={15} /> : <Upload size={15} />}
              {importPass ? '验证口令并导入' : '仅导入密钥'}
            </button>
          </>
        ) : (
          <>
            <button type="button" className="btn btn-secondary" onClick={() => void onRescan()} disabled={scanning}>
              {scanning ? <Spinner size={15} /> : <RefreshCw size={15} />} 重新扫描
            </button>
            <button type="button" className="btn btn-primary" onClick={() => void importAll()} disabled={!importable.length || importAllBusy}>
              {importAllBusy ? <Spinner size={15} /> : <Upload size={15} />}
              全部导入{importable.length ? ` · ${importable.length}` : ''}
            </button>
          </>
        )
      }
    >
      {importTarget ? (
        <div className="form-sections">
          <Alert kind="info">
            这把私钥设置了口令。填写口令可以立即验证并用主密码加密保存，便于之后查看口令、轮换或修改口令；留空也可以先导入，稍后在密钥详情中验证。
          </Alert>
          <Field label="私钥口令" optional hint="留空表示暂不验证口令；之后可在密钥详情中点击「验证并保存口令」。">
            <PasswordInput
              value={importPass}
              onChange={(v) => {
                setImportPass(v);
                if (importError) setImportError('');
              }}
              placeholder="输入导入前设置的私钥口令"
              autoFocus
              onEnter={() => void submitImport()}
            />
          </Field>
          {importError && <Alert kind="error">{importError}</Alert>}
        </div>
      ) : !scan ? (
        <div className="kube-empty-line"><Spinner size={15} /> 正在扫描 {sshDir}…</div>
      ) : candidates.length === 0 ? (
        <EmptyState
          compact
          icon={<FolderOpen size={24} />}
          title={scan.exists ? '没有发现可导入的私钥' : 'SSH 目录还不存在'}
          description={
            scan.exists
              ? <>在 <span className="mono">{sshDir}</span> 中没有找到 OpenSSH 或 PEM 格式的私钥文件。用 <span className="mono">ssh-keygen</span> 生成密钥后，再点击「重新扫描」。</>
              : '首次导出密钥时会自动创建该目录并设置 0700 权限；该权限不限制同用户进程与 AI Agent，目录中的私钥文件对它们可见。也可以先把已有私钥文件放入该目录后重新扫描。'
          }
          action={
            <button type="button" className="btn btn-secondary" onClick={() => void onRescan()} disabled={scanning}>
              <RefreshCw size={15} /> 重新扫描
            </button>
          }
        />
      ) : (
        <div className="cand-list ssh-key-import-list">
          {candidates.map((c) => (
            <div key={c.path} className="cand-row">
              <AlgoTile typeId={c.type_id} size="md" />
              <div className="cand-main">
                <div className="cand-title-row">
                  <span className="cand-file mono">{c.filename}</span>
                  <span className="cand-type">{c.type_label}</span>
                  {c.encrypted ? (
                    <span className="chip-soft chip-warn"><LockKeyhole size={12} /> 已加密</span>
                  ) : (
                    <span className="chip-soft chip-muted">无口令</span>
                  )}
                  {c.imported ? (
                    <span className="chip-soft chip-moss"><CircleCheck size={12} /> 已在保险库</span>
                  ) : (
                    <span className="chip-soft chip-brass">可导入</span>
                  )}
                </div>
                <div className="cand-sub">
                  {c.comment && <span className="cand-comment">{c.comment}</span>}
                  <span className="mono cand-fp" title={c.fingerprint}>{shortFingerprint(c.fingerprint)}</span>
                  <CopyButton text={c.fingerprint} title="复制指纹" />
                </div>
              </div>
              <div className="cand-actions">
                {c.imported && c.key_id != null ? (
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => onOpenKey(c.key_id!)}>
                    查看密钥
                  </button>
                ) : (
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => startImport(c)}>
                    {c.encrypted ? <LockKeyhole size={14} /> : <Upload size={14} />}
                    导入
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </Modal>
  );
}
