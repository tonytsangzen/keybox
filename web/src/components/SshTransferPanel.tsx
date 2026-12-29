import { useCallback, useEffect, useRef, useState, type ChangeEvent, type Dispatch, type DragEvent, type SetStateAction } from 'react';
import {
  ArrowUp,
  Ban,
  CircleCheck,
  CircleX,
  Download,
  File as FileIcon,
  Folder,
  FolderDown,
  FolderPlus,
  HardDriveDownload,
  Home,
  Link2,
  LoaderCircle,
  PanelRightClose,
  RefreshCw,
  Upload,
  X,
} from 'lucide-react';
import { api, ApiError, stageSshUpload, type SshUploadItem } from '../api';
import type { LocalListing, RemoteEntry, RemoteListing, TransferJobInfo } from '../types';
import { collectDroppedFiles, formatBytes, joinRemote, LOCAL_MIME, REMOTE_MIME, type DroppedFile } from '../lib/sshFiles';
import { Spinner, cx, useToast } from './ui';

const JOB_STATUS: Record<TransferJobInfo['status'], { label: string }> = {
  queued: { label: '排队中' },
  running: { label: '传输中' },
  done: { label: '已完成' },
  partial: { label: '部分失败' },
  failed: { label: '失败' },
  canceled: { label: '已取消' },
};

function parentPath(path: string): string {
  if (!path || path === '/') return '/';
  const trimmed = path.replace(/\/+$/, '');
  const idx = trimmed.lastIndexOf('/');
  if (idx <= 0) return '/';
  return trimmed.slice(0, idx);
}

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

interface FileRowProps {
  entry: RemoteEntry;
  selected: boolean;
  onSelect: (e: React.MouseEvent, path: string) => void;
  onOpenDir: (path: string) => void;
  onDragStart: (e: DragEvent<HTMLDivElement>, entry: RemoteEntry) => void;
}

function FileRow({ entry, selected, onSelect, onOpenDir, onDragStart }: FileRowProps) {
  return (
    <div
      className={cx('file-row', selected && 'file-row-selected')}
      draggable
      role="button"
      tabIndex={0}
      data-entry-type={entry.type}
      data-entry-name={entry.name}
      onClick={(e) => onSelect(e, entry.path)}
      onDoubleClick={() => {
        if (entry.type === 'dir') onOpenDir(entry.path);
      }}
      onKeyDown={(e) => {
        if (e.key === 'Enter' && entry.type === 'dir') onOpenDir(entry.path);
      }}
      onDragStart={(e) => onDragStart(e, entry)}
      title={`${entry.path}${entry.type === 'dir' ? '\n双击进入目录' : `\n${formatBytes(entry.size)}`}\n拖动到另一侧即可传输；⌘/Ctrl 点击可多选`}
    >
      <span className={cx('file-row-icon', entry.type === 'dir' && 'tone-brass')}>
        {entry.type === 'dir' ? <Folder size={15} /> : <FileIcon size={15} />}
      </span>
      <span className="file-row-name">{entry.name}</span>
      {entry.is_link && <Link2 size={12} className="file-row-link" aria-label="符号链接" />}
      <span className="file-row-size">{entry.type === 'dir' ? '' : formatBytes(entry.size)}</span>
    </div>
  );
}

function PathBar({ path, label, onNavigate }: { path: string; label: string; onNavigate: (path: string) => void }) {
  const [value, setValue] = useState(path);
  useEffect(() => {
    setValue(path);
  }, [path]);
  return (
    <input
      className="file-pane-path"
      value={value}
      onChange={(e) => setValue(e.target.value)}
      onKeyDown={(e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          const next = value.trim();
          if (next) onNavigate(next);
          (e.target as HTMLInputElement).blur();
        } else if (e.key === 'Escape') {
          setValue(path);
          (e.target as HTMLInputElement).blur();
        }
      }}
      title={`当前路径：${path}\n可直接输入路径后按回车跳转`}
      aria-label={label}
      spellCheck={false}
    />
  );
}

interface SshTransferPanelProps {
  sessionId: string;
  connected: boolean;
  collapsed: boolean;
  onClose: () => void;
  onToggleCollapsed: () => void;
  onRemoteDirChange: (dir: string) => void;
}

export function SshTransferPanel({ sessionId, connected, collapsed, onClose, onToggleCollapsed, onRemoteDirChange }: SshTransferPanelProps) {
  const toast = useToast();
  const [remote, setRemote] = useState<RemoteListing | null>(null);
  const [local, setLocal] = useState<LocalListing | null>(null);
  const [remoteLoading, setRemoteLoading] = useState(false);
  const [localLoading, setLocalLoading] = useState(false);
  const [remoteError, setRemoteError] = useState('');
  const [localError, setLocalError] = useState('');
  const [remoteSel, setRemoteSel] = useState<Set<string>>(new Set());
  const [localSel, setLocalSel] = useState<Set<string>>(new Set());
  const [jobs, setJobs] = useState<TransferJobInfo[]>([]);
  const [busyMsg, setBusyMsg] = useState('');
  const [newDirOpen, setNewDirOpen] = useState(false);
  const [newDirName, setNewDirName] = useState('');
  const [mkdirBusy, setMkdirBusy] = useState(false);
  const [dragOver, setDragOver] = useState<'remote' | 'local' | null>(null);

  const remotePathRef = useRef<string | null>(null);
  const localPathRef = useRef<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadRemote = useCallback(
    async (path?: string) => {
      setRemoteLoading(true);
      setRemoteError('');
      try {
        const data = await api.sshListRemote(sessionId, path ?? remotePathRef.current ?? '');
        remotePathRef.current = data.path;
        setRemote(data);
        setRemoteSel(new Set());
        onRemoteDirChange(data.path);
      } catch (e) {
        setRemoteError(errorText(e, '无法读取远程目录'));
      } finally {
        setRemoteLoading(false);
      }
    },
    [sessionId, onRemoteDirChange],
  );

  const loadLocal = useCallback(async (path: string) => {
    setLocalLoading(true);
    setLocalError('');
    try {
      const data = await api.sshListLocal(path);
      localPathRef.current = data.path;
      setLocal(data);
      setLocalSel(new Set());
    } catch (e) {
      setLocalError(errorText(e, '无法读取本地目录'));
    } finally {
      setLocalLoading(false);
    }
  }, []);

  const initLocal = useCallback(async () => {
    setLocalLoading(true);
    setLocalError('');
    try {
      let data = await api.sshListLocal('');
      if (data.downloads && data.downloads !== data.path) {
        data = await api.sshListLocal(data.downloads);
      }
      localPathRef.current = data.path;
      setLocal(data);
      setLocalSel(new Set());
    } catch (e) {
      setLocalError(errorText(e, '无法读取本地目录'));
    } finally {
      setLocalLoading(false);
    }
  }, []);

  useEffect(() => {
    remotePathRef.current = null;
    localPathRef.current = null;
    setRemote(null);
    setLocal(null);
    setJobs([]);
    setRemoteSel(new Set());
    setLocalSel(new Set());
    setNewDirOpen(false);
    setNewDirName('');
    void loadRemote('');
    void initLocal();
  }, [sessionId, loadRemote, initLocal]);

  // Poll transfer jobs; refresh the affected listings when a job reaches a terminal state.
  useEffect(() => {
    let cancelled = false;
    const seen = new Map<string, string>();
    const tick = async () => {
      try {
        const res = await api.sshListTransfers(sessionId);
        if (cancelled) return;
        let changed = false;
        for (const job of res.jobs) {
          const prev = seen.get(job.id);
          const terminal = job.status !== 'running' && job.status !== 'queued';
          if (terminal && prev !== job.status) changed = true;
          seen.set(job.id, job.status);
        }
        setJobs(res.jobs);
        if (changed) {
          if (remotePathRef.current !== null) void loadRemote(remotePathRef.current);
          if (localPathRef.current !== null) void loadLocal(localPathRef.current);
        }
      } catch {
        /* session may have closed; polling resumes only while mounted */
      }
    };
    void tick();
    const timer = window.setInterval(() => void tick(), 600);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [sessionId, loadRemote, loadLocal]);

  const stagingFiles = async (files: DroppedFile[], remoteDir: string) => {
    if (files.length === 0) return;
    try {
      const items: SshUploadItem[] = [];
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        setBusyMsg(`正在读取本地文件 ${i + 1}/${files.length}：${f.name}`);
        const staged = await stageSshUpload(f.file, f.name);
        items.push({ upload_id: staged.upload_id, name: f.name });
      }
      setBusyMsg('正在创建传输任务…');
      await api.sshStartUpload(sessionId, { remote_dir: remoteDir, items });
      toast({
        kind: 'info',
        title: '已加入上传队列',
        message: `${files.length} 个文件 → ${remoteDir || '远程主目录'}`,
      });
    } catch (e) {
      toast({ kind: 'error', title: '上传失败', message: errorText(e, '无法上传所选文件') });
    } finally {
      setBusyMsg('');
    }
  };

  const startLocalUpload = async (paths: string[], remoteDir: string) => {
    if (paths.length === 0) return;
    try {
      await api.sshStartUpload(sessionId, {
        remote_dir: remoteDir,
        items: paths.map((p) => ({ local_path: p })),
      });
      toast({
        kind: 'info',
        title: '已加入上传队列',
        message: `${paths.length} 项 → ${remoteDir || '远程主目录'}`,
      });
    } catch (e) {
      toast({ kind: 'error', title: '无法开始上传', message: errorText(e, '请稍后重试') });
    }
  };

  const startDownload = async (paths: string[]) => {
    if (paths.length === 0) return;
    const localDir = localPathRef.current;
    if (!localDir) {
      toast({ kind: 'warning', title: '请先选择本机目录', message: '在下方本机文件区打开一个目录后再下载' });
      return;
    }
    try {
      await api.sshStartDownload(sessionId, {
        local_dir: localDir,
        items: paths.map((p) => ({ remote_path: p })),
      });
      toast({ kind: 'info', title: '已加入下载队列', message: `${paths.length} 项 → ${localDir}` });
    } catch (e) {
      toast({ kind: 'error', title: '无法开始下载', message: errorText(e, '请稍后重试') });
    }
  };

  const onPickFiles = async (e: ChangeEvent<HTMLInputElement>) => {
    const list = e.target.files;
    const files: DroppedFile[] = list ? Array.from(list).map((file) => ({ file, name: file.name })) : [];
    e.target.value = '';
    await stagingFiles(files, remotePathRef.current ?? '');
  };

  const createDir = async () => {
    const name = newDirName.trim();
    if (!name || mkdirBusy) return;
    if (name === '.' || name === '..' || name.includes('/') || name.includes('\\')) {
      toast({ kind: 'warning', title: '文件夹名称无效', message: '名称不能包含斜杠或为 . / ..' });
      return;
    }
    setMkdirBusy(true);
    try {
      await api.sshMkdir(sessionId, joinRemote(remotePathRef.current ?? '/', name));
      setNewDirOpen(false);
      setNewDirName('');
      await loadRemote(remotePathRef.current ?? '');
    } catch (e) {
      toast({ kind: 'error', title: '新建文件夹失败', message: errorText(e, '请稍后重试') });
    } finally {
      setMkdirBusy(false);
    }
  };

  const cancelJob = async (jobId: string) => {
    try {
      await api.sshCancelTransfer(sessionId, jobId);
    } catch (e) {
      toast({ kind: 'error', title: '取消失败', message: errorText(e, '请稍后重试') });
    }
  };

  const onRemoteDragOver = (e: DragEvent<HTMLDivElement>) => {
    const types = Array.from(e.dataTransfer.types ?? []);
    if (types.includes(LOCAL_MIME) || types.includes('Files')) {
      e.preventDefault();
      e.dataTransfer.dropEffect = 'copy';
      if (dragOver !== 'remote') setDragOver('remote');
    }
  };

  const onLocalDragOver = (e: DragEvent<HTMLDivElement>) => {
    const types = Array.from(e.dataTransfer.types ?? []);
    if (types.includes(REMOTE_MIME)) {
      e.preventDefault();
      e.dataTransfer.dropEffect = 'copy';
      if (dragOver !== 'local') setDragOver('local');
    }
  };

  const onPaneDragLeave = (e: DragEvent<HTMLDivElement>) => {
    if (e.currentTarget.contains(e.relatedTarget as Node | null)) return;
    setDragOver(null);
  };

  const onRemoteDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragOver(null);
    const dt = e.dataTransfer;
    const remoteDir = remotePathRef.current ?? '';
    const localRaw = dt.getData(LOCAL_MIME);
    if (localRaw) {
      try {
        const payload = JSON.parse(localRaw) as { sessionId: string; paths: string[] };
        if (payload.sessionId !== sessionId || !Array.isArray(payload.paths) || payload.paths.length === 0) return;
        void startLocalUpload(payload.paths, remoteDir);
      } catch {
        /* ignore malformed drag payloads */
      }
      return;
    }
    if (dt.files && dt.files.length > 0) {
      const pending = collectDroppedFiles(dt);
      void (async () => {
        const files = await pending;
        await stagingFiles(files, remoteDir);
      })();
    }
  };

  const onLocalDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragOver(null);
    const raw = e.dataTransfer.getData(REMOTE_MIME);
    if (!raw) return;
    try {
      const payload = JSON.parse(raw) as { sessionId: string; paths: string[] };
      if (payload.sessionId !== sessionId || !Array.isArray(payload.paths) || payload.paths.length === 0) return;
      void startDownload(payload.paths);
    } catch {
      /* ignore malformed drag payloads */
    }
  };

  const onRemoteDragStart = (e: DragEvent<HTMLDivElement>, entry: RemoteEntry) => {
    const paths = remoteSel.has(entry.path) ? Array.from(remoteSel) : [entry.path];
    e.dataTransfer.setData(REMOTE_MIME, JSON.stringify({ sessionId, paths }));
    e.dataTransfer.effectAllowed = 'copy';
  };

  const onLocalDragStart = (e: DragEvent<HTMLDivElement>, entry: RemoteEntry) => {
    const paths = localSel.has(entry.path) ? Array.from(localSel) : [entry.path];
    e.dataTransfer.setData(LOCAL_MIME, JSON.stringify({ sessionId, paths }));
    e.dataTransfer.effectAllowed = 'copy';
  };

  const selectEntry = (e: React.MouseEvent, path: string, setSel: Dispatch<SetStateAction<Set<string>>>) => {
    e.stopPropagation();
    setSel((prev) => {
      if (e.metaKey || e.ctrlKey) {
        const next = new Set(prev);
        if (next.has(path)) next.delete(path);
        else next.add(path);
        return next;
      }
      if (prev.size === 1 && prev.has(path)) return prev;
      return new Set([path]);
    });
  };

  const sortedJobs = [...jobs].sort((a, b) => b.created_at - a.created_at);
  const activeJobs = jobs.filter((j) => j.status === 'running' || j.status === 'queued').length;
  const remoteSelectedPaths = Array.from(remoteSel);
  const localSelectedPaths = Array.from(localSel);

  if (collapsed) {
    return (
      <aside className="transfer-panel transfer-panel-collapsed" aria-label="文件传输">
        <button
          type="button"
          className="side-rail-toggle"
          onClick={onToggleCollapsed}
          title="展开文件传输侧边栏"
          aria-label="展开文件传输侧边栏"
        >
          <FolderDown size={16} />
        </button>
      </aside>
    );
  }

  return (
    <aside className="transfer-panel" aria-label="文件传输">
      <div className="transfer-panel-head">
        <div className="transfer-panel-title">
          <FolderDown size={15} />
          <span>文件传输</span>
          <span className="transfer-panel-proto">SFTP · SCP</span>
        </div>
        <div className="panel-head-actions">
          <button
            type="button"
            className="icon-btn"
            onClick={onToggleCollapsed}
            title="收起右侧边栏"
            aria-label="收起文件传输侧边栏"
          >
            <PanelRightClose size={15} />
          </button>
          <button type="button" className="icon-btn" onClick={onClose} title="关闭文件传输面板" aria-label="关闭文件传输面板">
            <X size={15} />
          </button>
        </div>
      </div>

      <div
        className={cx('file-pane', 'file-pane-remote', dragOver === 'remote' && 'file-pane-drop')}
        onDragOver={onRemoteDragOver}
        onDragLeave={onPaneDragLeave}
        onDrop={onRemoteDrop}
        data-testid="remote-pane"
      >
        <div className="file-pane-head">
          <div className="file-pane-label">
            <span className="file-pane-dot tone-brass" />
            <span>远程</span>
            <PathBar path={remote?.path ?? ''} label="远程路径" onNavigate={(p) => void loadRemote(p)} />
          </div>
          <div className="file-pane-actions">
            <button
              type="button"
              className="icon-btn file-action-btn"
              title="上级目录"
              aria-label="远程上级目录"
              disabled={!remote || remote.path === '/'}
              onClick={() => void loadRemote(parentPath(remote?.path ?? '/'))}
            >
              <ArrowUp size={14} />
            </button>
            <button
              type="button"
              className="icon-btn file-action-btn"
              title="刷新远程目录"
              aria-label="刷新远程目录"
              disabled={remoteLoading}
              onClick={() => void loadRemote(remote?.path ?? '')}
            >
              {remoteLoading ? <LoaderCircle size={14} className="spin" /> : <RefreshCw size={14} />}
            </button>
            <button
              type="button"
              className="icon-btn file-action-btn"
              title="新建文件夹"
              aria-label="新建远程文件夹"
              disabled={!connected || !remote}
              onClick={() => {
                setNewDirOpen(true);
                setNewDirName('');
              }}
            >
              <FolderPlus size={14} />
            </button>
            <button
              type="button"
              className="icon-btn file-action-btn"
              title="上传本机文件到当前远程目录"
              aria-label="上传本机文件"
              disabled={!connected || !remote || !!busyMsg}
              onClick={() => fileInputRef.current?.click()}
            >
              <Upload size={14} />
            </button>
            <button
              type="button"
              className="icon-btn file-action-btn"
              title={`下载所选到本机目录${local ? `：${local.path}` : ''}`}
              aria-label="下载所选"
              disabled={remoteSelectedPaths.length === 0 || !local || !!busyMsg}
              onClick={() => void startDownload(remoteSelectedPaths)}
            >
              <Download size={14} />
            </button>
            <input ref={fileInputRef} type="file" multiple style={{ display: 'none' }} onChange={(e) => void onPickFiles(e)} />
          </div>
        </div>

        {newDirOpen && (
          <form
            className="file-newdir"
            onSubmit={(e) => {
              e.preventDefault();
              void createDir();
            }}
          >
            <input
              autoFocus
              value={newDirName}
              onChange={(e) => setNewDirName(e.target.value)}
              placeholder="新文件夹名称"
              aria-label="新文件夹名称"
              disabled={mkdirBusy}
              onKeyDown={(e) => {
                if (e.key === 'Escape') {
                  setNewDirOpen(false);
                  setNewDirName('');
                }
              }}
            />
            <button type="submit" className="btn btn-primary btn-sm" disabled={mkdirBusy || !newDirName.trim()}>
              创建
            </button>
            <button
              type="button"
              className="icon-btn file-action-btn"
              aria-label="取消新建"
              onClick={() => {
                setNewDirOpen(false);
                setNewDirName('');
              }}
            >
              <X size={13} />
            </button>
          </form>
        )}

        <div className="file-list" role="list" aria-label="远程文件列表">
          {remoteLoading && !remote && (
            <div className="file-empty">
              <Spinner size={14} /> 正在读取远程目录…
            </div>
          )}
          {remoteError && <div className="file-empty file-empty-error">{remoteError}</div>}
          {remote && remote.entries.length === 0 && !remoteError && <div className="file-empty">空目录</div>}
          {remote?.entries.map((entry) => (
            <FileRow
              key={entry.path}
              entry={entry}
              selected={remoteSel.has(entry.path)}
              onSelect={(e, p) => selectEntry(e, p, setRemoteSel)}
              onOpenDir={(p) => void loadRemote(p)}
              onDragStart={onRemoteDragStart}
            />
          ))}
        </div>
        <div className="file-pane-hint">
          {busyMsg ? (
            <span className="file-busy">
              <LoaderCircle size={12} className="spin" /> {busyMsg}
            </span>
          ) : remoteSel.size > 0 ? (
            `已选 ${remoteSel.size} 项 · 下载到下方本机目录，或拖到本机区域`
          ) : (
            '拖入本机文件或文件夹即可上传 · 双击进入目录'
          )}
        </div>
      </div>

      <div
        className={cx('file-pane', 'file-pane-local', dragOver === 'local' && 'file-pane-drop')}
        onDragOver={onLocalDragOver}
        onDragLeave={onPaneDragLeave}
        onDrop={onLocalDrop}
        data-testid="local-pane"
      >
        <div className="file-pane-head">
          <div className="file-pane-label">
            <span className="file-pane-dot tone-steel" />
            <span>本机</span>
            <PathBar path={local?.path ?? ''} label="本机路径" onNavigate={(p) => void loadLocal(p)} />
          </div>
          <div className="file-pane-actions">
            <button
              type="button"
              className="icon-btn file-action-btn"
              title="主目录"
              aria-label="本机主目录"
              disabled={!local}
              onClick={() => void loadLocal(local?.home ?? '')}
            >
              <Home size={14} />
            </button>
            <button
              type="button"
              className="icon-btn file-action-btn"
              title="下载目录"
              aria-label="本机下载目录"
              disabled={!local}
              onClick={() => void loadLocal(local?.downloads ?? '')}
            >
              <HardDriveDownload size={14} />
            </button>
            <button
              type="button"
              className="icon-btn file-action-btn"
              title="上级目录"
              aria-label="本机上级目录"
              disabled={!local || local.path === '/'}
              onClick={() => void loadLocal(parentPath(local?.path ?? '/'))}
            >
              <ArrowUp size={14} />
            </button>
            <button
              type="button"
              className="icon-btn file-action-btn"
              title="刷新本机目录"
              aria-label="刷新本机目录"
              disabled={localLoading}
              onClick={() => void loadLocal(local?.path ?? '')}
            >
              {localLoading ? <LoaderCircle size={14} className="spin" /> : <RefreshCw size={14} />}
            </button>
          </div>
        </div>

        <div className="file-list" role="list" aria-label="本机文件列表">
          {localLoading && !local && (
            <div className="file-empty">
              <Spinner size={14} /> 正在读取本机目录…
            </div>
          )}
          {localError && <div className="file-empty file-empty-error">{localError}</div>}
          {local && local.entries.length === 0 && !localError && <div className="file-empty">空目录</div>}
          {local?.entries.map((entry) => (
            <FileRow
              key={entry.path}
              entry={entry}
              selected={localSel.has(entry.path)}
              onSelect={(e, p) => selectEntry(e, p, setLocalSel)}
              onOpenDir={(p) => void loadLocal(p)}
              onDragStart={onLocalDragStart}
            />
          ))}
        </div>
        <div className="file-pane-hint">
          {localSel.size > 0
            ? `已选 ${localSel.size} 项 · 拖到上方远程区域，或点「上传」按钮`
            : '拖出远程文件到这里即可下载 · 双击进入目录'}
        </div>
      </div>

      <div className="file-pane-local-actions">
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          disabled={localSelectedPaths.length === 0 || !connected || !!busyMsg}
          onClick={() => void startLocalUpload(localSelectedPaths, remotePathRef.current ?? '')}
        >
          <Upload size={13} /> 上传所选{localSelectedPaths.length > 1 ? `（${localSelectedPaths.length}）` : ''}
        </button>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          disabled={remoteSelectedPaths.length === 0 || !local || !!busyMsg}
          onClick={() => void startDownload(remoteSelectedPaths)}
        >
          <Download size={13} /> 下载所选{remoteSelectedPaths.length > 1 ? `（${remoteSelectedPaths.length}）` : ''}
        </button>
      </div>

      {sortedJobs.length > 0 && (
        <div className="transfer-jobs" aria-label="传输队列">
          <div className="transfer-jobs-head">
            <span>传输队列</span>
            <span className="transfer-jobs-count">
              {activeJobs > 0 ? `${activeJobs} 个进行中 · ` : ''}
              {sortedJobs.length} 个任务
            </span>
          </div>
          <div className="transfer-jobs-list">
            {sortedJobs.map((job) => {
              const pct =
                job.total_bytes > 0
                  ? Math.min(100, Math.round((job.transferred_bytes / job.total_bytes) * 100))
                  : job.status === 'done'
                    ? 100
                    : 0;
              const active = job.status === 'running' || job.status === 'queued';
              const failedItems = job.items.filter((it) => it.status === 'failed' || it.status === 'canceled');
              return (
                <div className="job-card" key={job.id} data-job-status={job.status}>
                  <div className="job-top">
                    <span className={cx('job-dir', job.direction === 'upload' ? 'tone-brass' : 'tone-steel')}>
                      {job.direction === 'upload' ? <Upload size={13} /> : <Download size={13} />}
                    </span>
                    <span className="job-title">
                      {job.direction === 'upload' ? '上传' : '下载'} {job.items.length} 个文件
                    </span>
                    <span className={cx('job-status', `job-status-${job.status}`)}>
                      {job.status === 'running' && <LoaderCircle size={11} className="spin" />}
                      {job.status === 'done' && <CircleCheck size={11} />}
                      {(job.status === 'failed' || job.status === 'partial') && <CircleX size={11} />}
                      {JOB_STATUS[job.status].label}
                    </span>
                    {active && (
                      <button
                        type="button"
                        className="icon-btn job-cancel"
                        title="取消传输"
                        aria-label="取消传输"
                        onClick={() => void cancelJob(job.id)}
                      >
                        <Ban size={13} />
                      </button>
                    )}
                  </div>
                  <div className="job-progress" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
                    <span style={{ width: `${pct}%` }} />
                  </div>
                  <div className="job-meta">
                    <span>
                      {formatBytes(job.transferred_bytes)} / {formatBytes(job.total_bytes)}
                    </span>
                    {job.error && (
                      <span className="job-error" title={job.error}>
                        {job.error}
                      </span>
                    )}
                  </div>
                  {failedItems.length > 0 && (
                    <div className="job-failed-list">
                      {failedItems.slice(0, 3).map((it, i) => (
                        <div className="job-failed-item" key={i} title={it.error}>
                          {it.name}
                          {it.error ? `：${it.error}` : ''}
                        </div>
                      ))}
                      {failedItems.length > 3 && <div className="job-failed-more">还有 {failedItems.length - 3} 项失败</div>}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </aside>
  );
}
