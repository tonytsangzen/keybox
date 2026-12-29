import { useCallback, useEffect, useMemo, useRef, useState, type DragEvent } from 'react';
import {
  Bot,
  ChevronDown,
  CircleAlert,
  Maximize2,
  Minimize2,
  CornerDownRight,
  FolderTree,
  History,
  KeyRound,
  LoaderCircle,
  Plus,
  Server,
  ShieldCheck,
  SquareTerminal,
  Upload,
  Waypoints,
  WifiOff,
  X,
} from 'lucide-react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { WebLinksAddon } from '@xterm/addon-web-links';
import '@xterm/xterm/css/xterm.css';
import { api, ApiError, openPodStream, openSshStream, stageSshUpload, type SshUploadItem } from '../api';
import type { HostInfo } from '../types';
import { SshTransferPanel } from '../components/SshTransferPanel';
import { TerminalAiPanel } from '../components/TerminalAiPanel';
import { HostAddressModal, aliveHostAddresses } from '../components/HostAddressModal';
import { Alert, Modal, Spinner, cx, useToast } from '../components/ui';
import { base64ToBytes, collectDroppedFiles, LOCAL_MIME } from '../lib/sshFiles';
import { relativeTime } from '../lib/format';

export interface TermTab {
  key: string;
  sessionId: string;
  kind: 'ssh' | 'pod';
  hostId: number;
  hostName: string;
  username: string;
  hostname: string;
  port: number;
  podClusterName?: string;
  podNamespace?: string;
  podName?: string;
  podContainer?: string;
  status: 'connected' | 'closed' | 'error';
  exitCode: number;
  error: string;
}

type StatusPatch = Partial<Pick<TermTab, 'status' | 'exitCode' | 'error'>>;

const TERM_THEME = {
  background: '#171613',
  foreground: '#efe8d8',
  cursor: '#d6a650',
  cursorAccent: '#171613',
  selectionBackground: 'rgba(214, 166, 80, 0.35)',
  black: '#22201c',
  red: '#d9786c',
  green: '#96b77a',
  yellow: '#d6a650',
  blue: '#7da3c4',
  magenta: '#b68fb6',
  cyan: '#7fb3ab',
  white: '#e7dfcf',
  brightBlack: '#746d60',
  brightRed: '#ee9184',
  brightGreen: '#b0cf93',
  brightYellow: '#ecc47d',
  brightBlue: '#9dbcd8',
  brightMagenta: '#cba9cb',
  brightCyan: '#9ccac2',
  brightWhite: '#fbf7ee',
};

function TerminalPane({
  tab,
  active,
  onStatus,
  onOpenAiSettings,
  fullscreen,
  onToggleFullscreen,
}: {
  tab: TermTab;
  active: boolean;
  onStatus: (sessionId: string, patch: StatusPatch) => void;
  onOpenAiSettings: () => void;
  fullscreen: boolean;
  onToggleFullscreen: () => void;
}) {
  const toast = useToast();
  const isPod = tab.kind === 'pod';
  const stageRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const activeRef = useRef(active);
  const statusRef = useRef(tab.status);
  const onStatusRef = useRef(onStatus);
  const lastSizeRef = useRef({ cols: 0, rows: 0 });
  const sendChainRef = useRef<Promise<void>>(Promise.resolve());
  const remoteDirRef = useRef('');
  const [panelOpen, setPanelOpen] = useState<boolean>(() => tab.kind !== 'pod');
  const [panelCollapsed, setPanelCollapsed] = useState<boolean>(() => tab.kind !== 'pod');
  const [assistantOpen, setAssistantOpen] = useState(false);
  const [assistantCollapsed, setAssistantCollapsed] = useState(false);
  const [stageDrag, setStageDrag] = useState(false);
  const [dropBusy, setDropBusy] = useState('');

  activeRef.current = active;
  statusRef.current = tab.status;
  onStatusRef.current = onStatus;

  const onRemoteDirChange = useCallback((dir: string) => {
    remoteDirRef.current = dir;
  }, []);

  useEffect(() => {
    const el = stageRef.current;
    if (!el) return;

    const term = new Terminal({
      cursorBlink: true,
      cursorStyle: 'bar',
      fontFamily: "'JetBrains Mono Variable', 'JetBrains Mono', 'SF Mono', ui-monospace, Menlo, monospace",
      fontSize: 13,
      lineHeight: 1.25,
      letterSpacing: 0,
      scrollback: 3000,
      allowTransparency: false,
      theme: TERM_THEME,
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.loadAddon(
      new WebLinksAddon((_event, uri) => {
        window.open(uri, '_blank', 'noopener,noreferrer');
      }),
    );
    term.open(el);
    termRef.current = term;
    fitRef.current = fitAddon;
    lastSizeRef.current = { cols: 0, rows: 0 };

    const doFit = () => {
      const node = stageRef.current;
      if (!node || node.clientWidth < 24 || node.clientHeight < 24) return;
      try {
        fitAddon.fit();
      } catch {
        /* layout not ready yet */
      }
      const { cols, rows } = term;
      if (cols > 0 && rows > 0 && (cols !== lastSizeRef.current.cols || rows !== lastSizeRef.current.rows)) {
        lastSizeRef.current = { cols, rows };
        if (statusRef.current === 'connected') {
          if (tab.kind === 'pod') api.podSessionResize(tab.sessionId, cols, rows).catch(() => {});
          else api.sshResize(tab.sessionId, cols, rows).catch(() => {});
        }
      }
    };

    let raf = 0;
    const scheduleFit = () => {
      if (raf) return;
      raf = requestAnimationFrame(() => {
        raf = 0;
        if (activeRef.current) doFit();
      });
    };
    const observer = new ResizeObserver(scheduleFit);
    observer.observe(el);
    requestAnimationFrame(() => {
      if (!activeRef.current) return;
      doFit();
      term.focus();
    });

    const inputDisposable = term.onData((data) => {
      const bytes = new TextEncoder().encode(data);
      sendChainRef.current = sendChainRef.current
        .then(() =>
          (tab.kind === 'pod' ? api.podSessionInput(tab.sessionId, bytes) : api.sshInput(tab.sessionId, bytes)).then(
            () => undefined,
          ),
        )
        .catch(() => undefined);
    });

    const abort = new AbortController();
    let disposed = false;
    let exitSeen = false;

    void (async () => {
      try {
        const res = tab.kind === 'pod' ? await openPodStream(tab.sessionId, abort.signal) : await openSshStream(tab.sessionId, abort.signal);
        const reader = res.body!.getReader();
        const decoder = new TextDecoder();
        let buffer = '';
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          let idx = buffer.indexOf('\n\n');
          while (idx >= 0) {
            const frame = buffer.slice(0, idx);
            buffer = buffer.slice(idx + 2);
            idx = buffer.indexOf('\n\n');
            if (!frame.startsWith('data: ')) continue;
            let ev: { type?: string; data?: string; code?: number; error?: string };
            try {
              ev = JSON.parse(frame.slice(6)) as typeof ev;
            } catch {
              continue;
            }
            if (ev.type === 'output' && typeof ev.data === 'string') {
              term.write(base64ToBytes(ev.data));
            } else if (ev.type === 'exit') {
              exitSeen = true;
              const code = typeof ev.code === 'number' ? ev.code : -1;
              const error = typeof ev.error === 'string' ? ev.error : '';
              if (error) {
                term.write(`\r\n\x1b[38;5;203m[会话错误] ${error}\x1b[0m\r\n`);
                onStatusRef.current(tab.sessionId, { status: 'error', exitCode: code, error });
              } else {
                term.write(`\r\n\x1b[2m[会话已结束，退出码 ${code}]\x1b[0m\r\n`);
                onStatusRef.current(tab.sessionId, { status: 'closed', exitCode: code, error: '' });
              }
            }
          }
        }
        if (!exitSeen && !disposed && !abort.signal.aborted) {
          term.write('\r\n\x1b[38;5;203m[连接已断开]\x1b[0m\r\n');
          onStatusRef.current(tab.sessionId, { status: 'error', exitCode: -1, error: '连接已断开' });
        }
      } catch (e) {
        if (disposed || abort.signal.aborted) return;
        const msg = e instanceof ApiError ? e.message : 'SSH 数据流中断';
        term.write(`\r\n\x1b[38;5;203m[${msg}]\x1b[0m\r\n`);
        onStatusRef.current(tab.sessionId, { status: 'error', exitCode: -1, error: msg });
      }
    })();

    return () => {
      disposed = true;
      abort.abort();
      cancelAnimationFrame(raf);
      observer.disconnect();
      inputDisposable.dispose();
      termRef.current = null;
      fitRef.current = null;
      term.dispose();
    };
  }, [tab.sessionId, tab.kind]);

  // Refit and focus when this tab becomes visible again or the side panel toggles.
  useEffect(() => {
    if (!active) return;
    const raf = requestAnimationFrame(() => {
      const el = stageRef.current;
      const term = termRef.current;
      const fa = fitRef.current;
      if (!el || !term || !fa || el.clientWidth < 24 || el.clientHeight < 24) return;
      try {
        fa.fit();
      } catch {
        /* ignore */
      }
      const { cols, rows } = term;
      if (cols > 0 && rows > 0 && (cols !== lastSizeRef.current.cols || rows !== lastSizeRef.current.rows)) {
        lastSizeRef.current = { cols, rows };
        if (statusRef.current === 'connected') {
          if (tab.kind === 'pod') api.podSessionResize(tab.sessionId, cols, rows).catch(() => {});
          else api.sshResize(tab.sessionId, cols, rows).catch(() => {});
        }
      }
      try {
        term.focus();
      } catch {
        /* ignore */
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [active, panelOpen, panelCollapsed, assistantOpen, assistantCollapsed, tab.sessionId, tab.kind]);

  const uploadLocalPaths = async (paths: string[]) => {
    if (paths.length === 0) return;
    try {
      await api.sshStartUpload(tab.sessionId, {
        remote_dir: remoteDirRef.current || '',
        items: paths.map((p) => ({ local_path: p })),
      });
      toast({
        kind: 'info',
        title: '已加入上传队列',
        message: `${paths.length} 项 → ${remoteDirRef.current || '远程主目录'}`,
      });
    } catch (e) {
      toast({ kind: 'error', title: '上传失败', message: e instanceof ApiError ? e.message : '无法上传所选文件' });
    }
  };

  const onStageDragOver = (e: DragEvent<HTMLDivElement>) => {
    if (isPod) return;
    const types = Array.from(e.dataTransfer.types ?? []);
    if (types.includes('Files') || types.includes(LOCAL_MIME)) {
      e.preventDefault();
      e.dataTransfer.dropEffect = 'copy';
      if (!stageDrag) setStageDrag(true);
    }
  };

  const onStageDragLeave = (e: DragEvent<HTMLDivElement>) => {
    if (e.currentTarget.contains(e.relatedTarget as Node | null)) return;
    setStageDrag(false);
  };

  const onStageDrop = (e: DragEvent<HTMLDivElement>) => {
    if (isPod) return;
    e.preventDefault();
    setStageDrag(false);
    const dt = e.dataTransfer;
    if (tab.status !== 'connected') {
      toast({ kind: 'warning', title: '会话已结束', message: '请新建标签页后再上传文件' });
      return;
    }
    setPanelOpen(true);
    const localRaw = dt.getData(LOCAL_MIME);
    if (localRaw) {
      try {
        const payload = JSON.parse(localRaw) as { paths?: string[] };
        if (payload.paths && payload.paths.length > 0) void uploadLocalPaths(payload.paths);
      } catch {
        /* ignore malformed payloads */
      }
      return;
    }
    if (dt.files && dt.files.length > 0) {
      const pending = collectDroppedFiles(dt);
      void (async () => {
        const files = await pending;
        if (files.length === 0) return;
        try {
          const items: SshUploadItem[] = [];
          for (let i = 0; i < files.length; i++) {
            setDropBusy(`正在读取本地文件 ${i + 1}/${files.length}：${files[i].name}`);
            const staged = await stageSshUpload(files[i].file, files[i].name);
            items.push({ upload_id: staged.upload_id, name: files[i].name });
          }
          await api.sshStartUpload(tab.sessionId, { remote_dir: remoteDirRef.current || '', items });
          toast({
            kind: 'info',
            title: '已加入上传队列',
            message: `${files.length} 个文件 → ${remoteDirRef.current || '远程主目录'}`,
          });
        } catch (err) {
          toast({ kind: 'error', title: '上传失败', message: err instanceof ApiError ? err.message : '无法上传拖入的文件' });
        } finally {
          setDropBusy('');
        }
      })();
    }
  };

  const sendTerminalInput = useCallback(
    async (text: string, execute: boolean): Promise<boolean> => {
      if (tab.status !== 'connected') {
        toast({ kind: 'warning', title: '会话未连接', message: '请先连接终端后再发送命令' });
        return false;
      }
      const payload = execute ? text + (text.endsWith('\n') ? '' : '\n') : text;
      try {
        const bytes = new TextEncoder().encode(payload);
        if (tab.kind === 'pod') await api.podSessionInput(tab.sessionId, bytes);
        else await api.sshInput(tab.sessionId, bytes);
        termRef.current?.focus();
        return true;
      } catch (e) {
        toast({ kind: 'error', title: '发送终端输入失败', message: e instanceof ApiError ? e.message : '无法写入终端会话' });
        return false;
      }
    },
    [tab.kind, tab.sessionId, tab.status, toast],
  );

  return (
    <div className="term-pane" style={{ display: active ? 'flex' : 'none' }} data-session-id={tab.sessionId}>
      <div className="term-meta-bar">
        <div className="term-meta-left">
          {tab.kind === 'pod' ? (
            <span
              className="term-meta-host mono"
              title={`Pod ${tab.podNamespace}/${tab.podName}${tab.podContainer ? ` · 容器 ${tab.podContainer}` : ''} · 集群 ${tab.podClusterName}`}
            >
              Pod · {tab.podNamespace}/{tab.podName}
              {tab.podContainer ? ` · ${tab.podContainer}` : ''} · {tab.podClusterName}
            </span>
          ) : (
            <span className="term-meta-host mono" title={`${tab.username}@${tab.hostname}:${tab.port}`}>
              {tab.username}@{tab.hostname}:{tab.port}
            </span>
          )}
          <span className={cx('term-state', `term-state-${tab.status}`)}>
            <span className="term-state-dot" />
            {tab.status === 'connected' ? '已连接' : tab.status === 'closed' ? '已结束' : '连接错误'}
            {tab.status !== 'connected' && tab.exitCode >= 0 ? ` · 退出码 ${tab.exitCode}` : ''}
          </span>
          {tab.error && (
            <span className="term-meta-error" title={tab.error}>
              {tab.error}
            </span>
          )}
        </div>
        <div className="term-meta-right">
          {fullscreen && (
            <button
              type="button"
              className="btn btn-sm term-files-btn"
              onClick={onToggleFullscreen}
              title="退出全屏模式（Esc 或点击）"
            >
              <Minimize2 size={14} /> 退出全屏
            </button>
          )}
          {tab.kind !== 'pod' && (
            <button
              type="button"
              className={cx('btn btn-sm term-files-btn', panelOpen ? 'btn-secondary' : 'btn-ghost')}
              onClick={() => {
                if (panelOpen && panelCollapsed) {
                  setPanelCollapsed(false);
                  return;
                }
                setPanelOpen((v) => {
                  const next = !v;
                  if (next) {
                    setAssistantOpen(false);
                    setPanelCollapsed(false);
                  }
                  return next;
                });
              }}
              title={panelOpen && panelCollapsed ? '展开 SFTP / SCP 文件传输面板' : '切换 SFTP / SCP 文件传输面板'}
              aria-pressed={panelOpen}
            >
              <FolderTree size={14} /> 文件传输
            </button>
          )}
          <button
            type="button"
            className={cx('btn btn-sm term-ai-btn', assistantOpen ? 'btn-secondary' : 'btn-ghost')}
            onClick={() => {
              if (assistantOpen && assistantCollapsed) {
                setAssistantCollapsed(false);
                return;
              }
              setAssistantOpen((v) => {
                const next = !v;
                if (next) {
                  setPanelOpen(false);
                  setAssistantCollapsed(false);
                }
                return next;
              });
            }}
            title={assistantOpen && assistantCollapsed ? '展开 AI 助手对话框' : '打开 AI 助手对话框辅助操作（建议命令执行前会进行安全预审核）'}
            aria-pressed={assistantOpen}
          >
            <Bot size={14} /> AI 助手
          </button>
        </div>
      </div>
      <div className="term-body">
        <div
          className={cx('term-stage', stageDrag && 'term-stage-drop')}
          onDragOver={onStageDragOver}
          onDragLeave={onStageDragLeave}
          onDrop={onStageDrop}
          onClick={() => termRef.current?.focus()}
        >
          <div className="term-xterm" ref={stageRef} />
          {!isPod && stageDrag && (
            <div className="term-drop-overlay">
              <Upload size={22} />
              <span>松开以上传到远程目录</span>
            </div>
          )}
          {!isPod && dropBusy && (
            <div className="term-drop-busy">
              <LoaderCircle size={14} className="spin" /> {dropBusy}
            </div>
          )}
        </div>
        {!isPod && panelOpen && (
          <SshTransferPanel
            sessionId={tab.sessionId}
            connected={tab.status === 'connected'}
            collapsed={panelCollapsed}
            onClose={() => setPanelOpen(false)}
            onToggleCollapsed={() => setPanelCollapsed((v) => !v)}
            onRemoteDirChange={onRemoteDirChange}
          />
        )}
        {assistantOpen && (
          <TerminalAiPanel
            session={{
              kind: tab.kind,
              hostId: tab.kind === 'ssh' ? tab.hostId : undefined,
              clusterId: tab.kind === 'pod' ? tab.hostId : undefined,
              hostName: tab.hostName,
              hostname: tab.hostname,
              username: tab.username,
              podClusterName: tab.podClusterName,
              podNamespace: tab.podNamespace,
              podName: tab.podName,
              podContainer: tab.podContainer,
            }}
            connected={tab.status === 'connected'}
            collapsed={assistantCollapsed}
            sendInput={sendTerminalInput}
            onClose={() => setAssistantOpen(false)}
            onToggleCollapsed={() => setAssistantCollapsed((v) => !v)}
            onOpenAiSettings={onOpenAiSettings}
          />
        )}
      </div>
    </div>
  );
}

export function TerminalPage({
  hosts,
  onGoHosts,
  onOpenSettings,
  openRequest,
  openPodRequest,
}: {
  hosts: HostInfo[];
  onGoHosts: () => void;
  onOpenSettings?: () => void;
  openRequest?: { hostId: number; address?: string; nonce: number } | null;
  openPodRequest?: { clusterId: number; namespace: string; pod: string; container: string; nonce: number } | null;
}) {
  const toast = useToast();
  const [tabs, setTabs] = useState<TermTab[]>([]);
  const [activeKey, setActiveKey] = useState<string | null>(null);
  const [fullscreen, setFullscreen] = useState(false);
  const [tabsReveal, setTabsReveal] = useState(false);
  const [pickerOpen, setPickerOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [connecting, setConnecting] = useState<{ hostId: number; name: string; address: string } | null>(null);
  const [pickerError, setPickerError] = useState('');
  const [addressChoice, setAddressChoice] = useState<{ host: HostInfo; fromHostsPage: boolean } | null>(null);
  const connectingHostId = connecting?.hostId ?? null;
  const tabsRef = useRef<TermTab[]>([]);
  const activeKeyRef = useRef<string | null>(null);
  const connectingRef = useRef<number | null>(null);
  const activeConnectRef = useRef<{
    hostId: number;
    connectId: string;
    hostName: string;
    fromHostsPage: boolean;
    cancelled: boolean;
  } | null>(null);
  const lastOpenRequestRef = useRef(0);
  const podOpeningRef = useRef(false);
  const lastPodOpenRequestRef = useRef(0);
  const nativeFsRef = useRef(false);
  tabsRef.current = tabs;
  activeKeyRef.current = activeKey;

  useEffect(
    () => () => {
      const pending = activeConnectRef.current;
      if (pending) {
        pending.cancelled = true;
        void api.sshCancelSessionConnect(pending.connectId).catch(() => {});
      }
      for (const t of tabsRef.current) {
        if (t.kind === 'pod') void api.closePodSession(t.sessionId).catch(() => {});
        else void api.sshCloseSession(t.sessionId).catch(() => {});
      }
    },
    [],
  );

  const openPicker = () => {
    setPickerError('');
    setQuery('');
    setPickerOpen(true);
  };

  const enterFullscreen = useCallback(() => {
    setFullscreen(true);
    setTabsReveal(false);
    if (typeof document !== 'undefined' && typeof document.documentElement.requestFullscreen === 'function') {
      nativeFsRef.current = true;
      document.documentElement.requestFullscreen().catch(() => {
        nativeFsRef.current = false;
      });
    }
  }, []);

  const exitFullscreen = useCallback(() => {
    setFullscreen(false);
    setTabsReveal(false);
    if (typeof document !== 'undefined' && document.fullscreenElement && typeof document.exitFullscreen === 'function') {
      nativeFsRef.current = false;
      document.exitFullscreen().catch(() => {});
    }
  }, []);

  const toggleFullscreen = useCallback(() => {
    if (fullscreen) exitFullscreen();
    else enterFullscreen();
  }, [fullscreen, enterFullscreen, exitFullscreen]);

  useEffect(() => {
    const onFullscreenChange = () => {
      if (!document.fullscreenElement && nativeFsRef.current) {
        nativeFsRef.current = false;
        setFullscreen(false);
        setTabsReveal(false);
      }
    };
    document.addEventListener('fullscreenchange', onFullscreenChange);
    return () => document.removeEventListener('fullscreenchange', onFullscreenChange);
  }, []);

  const activate = useCallback((key: string | null) => {
    activeKeyRef.current = key;
    setActiveKey(key);
  }, []);

  const cancelConnect = useCallback(() => {
    const attempt = activeConnectRef.current;
    if (!attempt) return;
    attempt.cancelled = true;
    activeConnectRef.current = null;
    connectingRef.current = null;
    setConnecting(null);
    void api.sshCancelSessionConnect(attempt.connectId).catch(() => {});
    if (attempt.fromHostsPage) {
      toast({ kind: 'info', title: '已取消 SSH 连接', message: `${attempt.hostName} 未连接` });
    }
  }, [toast]);

  const connectHost = useCallback(
    async (host: HostInfo, fromHostsPage = false, selectedAddress?: string) => {
      if (connectingRef.current !== null) return false;
      const connectId = `c_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
      const attempt = {
        hostId: host.id,
        connectId,
        hostName: host.name,
        fromHostsPage,
        cancelled: false,
      };
      const connectAddress = selectedAddress || host.hostname;
      activeConnectRef.current = attempt;
      connectingRef.current = host.id;
      setConnecting({ hostId: host.id, name: host.name, address: `${host.username}@${connectAddress}:${host.port}` });
      if (!fromHostsPage) setPickerError('');
      try {
        const info = await api.sshCreateSession({
          host_id: host.id,
          ...(selectedAddress ? { address: selectedAddress } : {}),
          cols: 100,
          rows: 30,
          connect_id: connectId,
        });
        if (attempt.cancelled) {
          void api.sshCloseSession(info.id).catch(() => {});
          return false;
        }
        const tab: TermTab = {
          key: info.id,
          sessionId: info.id,
          kind: 'ssh',
          hostId: info.host_id,
          hostName: info.host_name,
          username: info.username,
          hostname: info.hostname,
          port: info.port,
          status: 'connected',
          exitCode: info.exit_code,
          error: info.error,
        };
        const next = [...tabsRef.current, tab];
        tabsRef.current = next;
        setTabs(next);
        activate(tab.key);
        setPickerOpen(false);
        setQuery('');
        if (fromHostsPage) {
          toast({
            kind: 'success',
            title: '已在内建 SSH 终端中连接',
            message: `${host.name} · ${info.username}@${info.hostname}:${info.port}`,
          });
        }
        return true;
      } catch (e) {
        if (attempt.cancelled) return false;
        if (e instanceof ApiError && e.code === 'cancelled') {
          if (fromHostsPage) toast({ kind: 'info', title: '已取消 SSH 连接', message: `${host.name} 未连接` });
          else setPickerError('SSH 连接已取消');
          return false;
        }
        const message = e instanceof ApiError ? e.message : '无法建立 SSH 会话';
        if (fromHostsPage) toast({ kind: 'error', title: '无法打开 SSH 会话', message });
        else setPickerError(message);
        return false;
      } finally {
        if (activeConnectRef.current?.connectId === connectId) {
          activeConnectRef.current = null;
          connectingRef.current = null;
          setConnecting(null);
        }
      }
    },
    [activate, toast],
  );

  const connectPodSession = useCallback(
    async (req: { clusterId: number; namespace: string; pod: string; container: string }) => {
      if (podOpeningRef.current) return;
      podOpeningRef.current = true;
      try {
        const info = await api.createPodSession(req.clusterId, {
          namespace: req.namespace,
          pod: req.pod,
          container: req.container || undefined,
          cols: 100,
          rows: 30,
        });
        const tab: TermTab = {
          key: info.id,
          sessionId: info.id,
          kind: 'pod',
          hostId: info.cluster_id,
          hostName: info.pod,
          username: '',
          hostname: info.cluster_name,
          port: 0,
          podClusterName: info.cluster_name,
          podNamespace: info.namespace,
          podName: info.pod,
          podContainer: info.container,
          status: 'connected',
          exitCode: info.exit_code,
          error: info.error,
        };
        const next = [...tabsRef.current, tab];
        tabsRef.current = next;
        setTabs(next);
        activate(tab.key);
        setPickerOpen(false);
        setQuery('');
        toast({
          kind: 'success',
          title: '已在内建终端中连接 Pod',
          message: `${info.namespace}/${info.pod}${info.container ? ` · 容器 ${info.container}` : ''} · ${info.cluster_name}`,
        });
      } catch (e) {
        toast({
          kind: 'error',
          title: '无法连接 Pod',
          message: e instanceof ApiError ? e.message : '无法建立 Pod 终端会话',
        });
      } finally {
        podOpeningRef.current = false;
      }
    },
    [activate, toast],
  );

  const pickHost = useCallback(
    (host: HostInfo, fromHostsPage = false, selectedAddress?: string) => {
      if (host.probe.status === 'failed') {
        toast({
          kind: 'warning',
          title: '无法连接：探测失败',
          message: `${host.name} 最近一次 Ping 探测未能连通，请先在远程主机页重新「检测连接」`,
        });
        return;
      }
      if (selectedAddress) {
        void connectHost(host, fromHostsPage, selectedAddress);
        return;
      }
      const alive = aliveHostAddresses(host);
      if (alive.length > 1) {
        setAddressChoice({ host, fromHostsPage });
        return;
      }
      void connectHost(host, fromHostsPage, alive.length === 1 ? alive[0].address : undefined);
    },
    [connectHost, toast],
  );

  // Host cards call this via App: open a new built-in terminal tab for the requested host.
  useEffect(() => {
    if (!openRequest || openRequest.nonce === lastOpenRequestRef.current) return;
    lastOpenRequestRef.current = openRequest.nonce;
    const host = hosts.find((h) => h.id === openRequest.hostId);
    if (!host) {
      toast({ kind: 'error', title: '无法打开 SSH 会话', message: '主机不存在或已被删除' });
      return;
    }
    pickHost(host, true, openRequest.address);
  }, [openRequest, hosts, pickHost, toast]);

  // Pod cards call this via App: open a new built-in terminal tab running kubectl exec in a PTY.
  useEffect(() => {
    if (!openPodRequest || openPodRequest.nonce === lastPodOpenRequestRef.current) return;
    lastPodOpenRequestRef.current = openPodRequest.nonce;
    void connectPodSession(openPodRequest);
  }, [openPodRequest, connectPodSession]);

  const updateStatus = useCallback((sessionId: string, patch: StatusPatch) => {
    setTabs((prev) => {
      const next = prev.map((t) => (t.sessionId === sessionId ? { ...t, ...patch } : t));
      tabsRef.current = next;
      return next;
    });
  }, []);

  const closeTab = useCallback((sessionId: string) => {
    const current = tabsRef.current;
    const idx = current.findIndex((t) => t.sessionId === sessionId);
    if (idx < 0) return;
    const next = current.filter((t) => t.sessionId !== sessionId);
    tabsRef.current = next;
    setTabs(next);
    if (activeKeyRef.current === sessionId) {
      const neighbor = next[Math.min(idx, next.length - 1)];
      activeKeyRef.current = neighbor ? neighbor.key : null;
      setActiveKey(neighbor ? neighbor.key : null);
    }
    if (current[idx].kind === 'pod') void api.closePodSession(sessionId).catch(() => {});
    else void api.sshCloseSession(sessionId).catch(() => {});
  }, []);

  const visibleHosts = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return hosts;
    return hosts.filter(
      (h) =>
        h.name.toLowerCase().includes(q) ||
        h.hostname.toLowerCase().includes(q) ||
        (h.addresses ?? []).some((a) => a.address.toLowerCase().includes(q)) ||
        h.username.toLowerCase().includes(q) ||
        (h.group?.name ?? '').toLowerCase().includes(q),
    );
  }, [hosts, query]);

  const recentHosts = useMemo(
    () =>
      hosts
        .filter((h) => h.last_connected_at != null)
        .sort((a, b) => {
          const byTime = (b.last_connected_at ?? 0) - (a.last_connected_at ?? 0);
          if (byTime !== 0) return byTime;
          return a.name.localeCompare(b.name, 'zh-Hans-CN', { numeric: true });
        }),
    [hosts],
  );

  const activeTab = tabs.find((t) => t.key === activeKey) ?? null;

  return (
    <div className={cx('terminal-page', fullscreen && 'terminal-page-fullscreen')}>
      {tabs.length === 0 ? (
        <div className="term-empty">
          <div className="term-empty-card">
            {connecting ? (
              <>
                <span className="term-empty-icon term-empty-icon-busy">
                  <Spinner size={26} />
                </span>
                <div className="term-empty-eyebrow">CONNECTING</div>
                <h2>正在建立 SSH 连接</h2>
                <p>
                  <strong>{connecting.name}</strong> · <span className="mono">{connecting.address}</span>
                </p>
                <p className="term-connect-note">正在完成地址解析、SSH 握手与认证；连接过程中可以随时取消。</p>
                <div className="term-empty-actions">
                  <button type="button" className="btn btn-secondary btn-lg" onClick={cancelConnect}>
                    <X size={16} /> 取消连接
                  </button>
                </div>
              </>
            ) : (
              <>
                <span className="term-empty-icon">
                  <SquareTerminal size={26} strokeWidth={1.9} />
                </span>
                <div className="term-empty-eyebrow">BUILT-IN SSH CLIENT</div>
                <h2>内建 SSH 终端</h2>
                <p>
                  在标签页中同时登录多台远程主机。终端基于 <code>xterm.js</code> 渲染，连接、认证、SFTP 与 SCP
                  传输由 <code>libssh2</code> 驱动；凭据直接取自保险库，无需手动复制私钥。
                </p>
                <div className="term-empty-actions">
                  <button type="button" className="btn btn-primary btn-lg" onClick={openPicker}>
                    <Plus size={16} /> 新建 SSH 连接
                  </button>
                  <button type="button" className="btn btn-secondary btn-lg" onClick={onGoHosts}>
                    <Server size={16} /> 管理远程主机
                  </button>
                </div>
                <div className="term-empty-hints">
                  <span>
                    <Upload size={14} /> 拖入本机文件或文件夹即可上传到当前远程目录
                  </span>
                  <span>
                    <KeyRound size={14} /> 自动使用主机绑定的密钥（含口令）或登录密码
                  </span>
                  <span>
                    <ShieldCheck size={14} /> 首次连接需核对主机指纹，确认后写入 Keybox known_hosts 数据库
                  </span>
                </div>
                {recentHosts.length > 0 && (
                  <div className="term-recent">
                    <div className="term-recent-head">
                      <span>
                        <History size={14} /> 历史连接
                      </span>
                      <em>{recentHosts.length} 台</em>
                    </div>
                    <div className="term-recent-list" role="list">
                      {recentHosts.map((h) => {
                        const failed = h.probe.status === 'failed';
                        const busy = connectingHostId === h.id;
                        const disabled = failed || connectingHostId !== null;
                        return (
                          <button
                            key={h.id}
                            type="button"
                            role="listitem"
                            className={cx('term-recent-row', failed && 'is-disabled')}
                            disabled={disabled}
                            onClick={() => pickHost(h)}
                            title={failed ? `探测失败：${h.probe.error || '无法连接到主机'}` : `${h.name}（主机名 ${h.hostname}）· ${h.username}:${h.port}`}
                          >
                            <span className="term-recent-icon">
                              {failed ? <WifiOff size={14} /> : h.is_jump ? <Waypoints size={14} /> : <Server size={14} />}
                            </span>
                            <span className="term-recent-main">
                              <span className="term-recent-title-row">
                                <span className="term-recent-name">{h.name}</span>
                                {h.hostname && h.hostname !== h.name && (
                                  <span className="term-recent-host mono">{h.hostname}</span>
                                )}
                              </span>
                              <span className="term-recent-addr mono">
                                {h.username}@{h.hostname}:{h.port}
                              </span>
                            </span>
                            <span className="term-recent-time">
                              {busy ? <Spinner size={12} /> : relativeTime(h.last_connected_at ?? 0, Math.floor(Date.now() / 1000))}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      ) : (
        <div
          className={cx('term-shell', fullscreen && 'term-shell-fullscreen')}
          onMouseMove={(e) => {
            if (fullscreen && tabsReveal && e.clientY > 58) setTabsReveal(false);
          }}
        >
          {fullscreen && (
            <>
              <div className="term-tabs-reveal-zone" onMouseEnter={() => setTabsReveal(true)} aria-hidden />
              {!tabsReveal && (
                <button
                  type="button"
                  className="term-tabs-reveal-handle"
                  onClick={() => setTabsReveal(true)}
                  title="显示标签栏"
                  aria-label="显示标签栏"
                >
                  <ChevronDown size={13} />
                </button>
              )}
            </>
          )}
          <div
            className={cx(
              'term-tabs',
              fullscreen && !tabsReveal && 'term-tabs-auto-hidden',
              fullscreen && tabsReveal && 'term-tabs-revealed',
            )}
            role="tablist"
            aria-label="SSH 会话标签页"
            onMouseEnter={() => {
              if (fullscreen) setTabsReveal(true);
            }}
            onMouseLeave={() => {
              if (fullscreen) setTabsReveal(false);
            }}
          >
            {tabs.map((t) => (
              <div
                key={t.key}
                className={cx('term-tab', t.key === activeKey && 'term-tab-active')}
                role="tab"
                aria-selected={t.key === activeKey}
                data-host={t.hostName}
                data-kind={t.kind}
              >
                <button
                  type="button"
                  className="term-tab-main"
                  onClick={() => activate(t.key)}
                  title={
                    t.kind === 'pod'
                      ? `Pod ${t.podNamespace}/${t.podName}${t.podContainer ? ` · 容器 ${t.podContainer}` : ''} · ${t.podClusterName}`
                      : `${t.hostName} · ${t.username}@${t.hostname}:${t.port}`
                  }
                >
                  <span className={cx('term-tab-dot', `term-state-${t.status}`)} />
                  <span className="term-tab-name">{t.kind === 'pod' ? t.podName : t.hostName}</span>
                  <span className="term-tab-sub">
                    {t.kind === 'pod' ? `${t.podNamespace} · ${t.podClusterName}` : `${t.username}@${t.hostname}`}
                  </span>
                </button>
                <button
                  type="button"
                  className="term-tab-close"
                  title="关闭标签页"
                  aria-label={`关闭 ${t.kind === 'pod' ? t.podName : t.hostName}`}
                  onClick={() => closeTab(t.sessionId)}
                >
                  <X size={13} />
                </button>
              </div>
            ))}
            <button
              type="button"
              className="term-tab-add"
              title="新建 SSH 连接"
              aria-label="新建 SSH 连接"
              onClick={openPicker}
              disabled={connecting !== null}
            >
              <Plus size={16} />
            </button>
            <div className="term-tabs-info">
              {connecting ? (
                <span className="term-connecting-chip">
                  <Spinner size={12} /> 正在连接 {connecting.name}…
                  <button type="button" className="term-connecting-cancel" onClick={cancelConnect}>
                    取消
                  </button>
                </span>
              ) : activeTab ? (
                <>
                  <span className={cx('term-state-dot', `term-state-${activeTab.status}`)} />
                  <span>{activeTab.status === 'connected' ? '会话运行中' : activeTab.status === 'closed' ? '会话已结束' : '会话异常'}</span>
                </>
              ) : null}
            </div>
            <button
              type="button"
              className="term-fullscreen-btn"
              onClick={toggleFullscreen}
              title={fullscreen ? '退出全屏模式' : '全屏模式（自动隐藏标签栏，悬停顶部边缘显示）'}
              aria-label={fullscreen ? '退出全屏' : '进入全屏'}
            >
              {fullscreen ? <Minimize2 size={14} /> : <Maximize2 size={14} />}
              {fullscreen ? '退出全屏' : '全屏'}
            </button>
          </div>
          <div className="term-panes">
            {tabs.map((t) => (
              <TerminalPane key={t.key} tab={t} active={t.key === activeKey} onStatus={updateStatus} onOpenAiSettings={() => { exitFullscreen(); onOpenSettings?.(); }} fullscreen={fullscreen} onToggleFullscreen={toggleFullscreen} />
            ))}
          </div>
        </div>
      )}

      <Modal
        open={pickerOpen}
        title="新建 SSH 连接"
        subtitle="选择一个远程主机，使用保险库中保存的密钥或登录密码建立会话。"
        icon={<SquareTerminal size={19} />}
        onClose={() => {
          if (connecting) cancelConnect();
          setPickerOpen(false);
        }}
        width={640}
        dismissible
        footer={
          connecting ? (
            <>
              <span className="term-connect-status">
                <Spinner size={14} /> 正在连接 {connecting.name}（<span className="mono">{connecting.address}</span>）…
              </span>
              <button type="button" className="btn btn-secondary" onClick={cancelConnect}>
                <X size={14} /> 取消连接
              </button>
            </>
          ) : undefined
        }
      >
        {hosts.length === 0 ? (
          <div className="term-picker-empty">
            <p>还没有远程主机。请先在「远程主机」中添加主机，并绑定认证密钥或保存登录密码。</p>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                setPickerOpen(false);
                onGoHosts();
              }}
            >
              <Server size={14} /> 前往远程主机
            </button>
          </div>
        ) : (
          <div className="term-picker">
            <input
              className="input term-host-search"
              placeholder="搜索主机名称、地址、用户或分组…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              autoFocus
              aria-label="搜索主机"
            />
            {pickerError && (
              <Alert kind="error">
                <span>{pickerError}</span>
              </Alert>
            )}
            <div className="term-host-list" role="list">
              {visibleHosts.length === 0 && <div className="term-host-empty">没有匹配的主机</div>}
              {visibleHosts.map((h) => {
                const failed = h.probe.status === 'failed';
                const usesJump = h.uses_jump || Boolean(h.jump_host_id);
                const disabled = failed || connectingHostId !== null;
                const reason = failed
                  ? `探测失败：${h.probe.error || '无法连接到主机'}（请先在远程主机页重新检测）`
                  : '';
                const busy = connectingHostId === h.id;
                return (
                  <button
                    key={h.id}
                    type="button"
                    role="listitem"
                    className={cx('term-host-row', disabled && 'term-host-row-disabled')}
                    disabled={disabled}
                    onClick={() => pickHost(h)}
                    title={reason || `连接到 ${h.username}@${h.hostname}:${h.port}${(h.extra_ips?.length ?? 0) > 0 ? `（共 ${(h.addresses?.length ?? 1)} 个地址）` : ''}`}
                    data-host-id={h.id}
                  >
                    <span className={cx('term-host-icon', failed && 'tone-danger', h.is_jump && !failed && 'tone-brass')}>
                      {failed ? <WifiOff size={16} /> : h.is_jump ? <Waypoints size={16} /> : <Server size={16} />}
                    </span>
                    <span className="term-host-main">
                      <span className="term-host-line">
                        <span className="term-host-name">{h.name}</span>
                        <span className="term-host-sub mono">
                          {h.username}@{h.hostname}:{h.port}
                        </span>
                      </span>
                      {reason && (
                        <span className="term-host-reason">
                          <CircleAlert size={11} /> {reason}
                        </span>
                      )}
                    </span>
                    <span className="term-host-tags">
                      {h.kind === 'kubernetes' && <span className="term-tag term-tag-kube">Kubernetes</span>}
                      {h.group && <span className="term-tag">{h.group.name}</span>}
                      {(h.addresses?.length ?? 0) > 1 && (
                        <span className="term-tag">{aliveHostAddresses(h).length} / {h.addresses.length} IP 存活</span>
                      )}
                      {h.is_jump && <span className="term-tag term-tag-warn">跳板机</span>}
                      {usesJump && !h.is_jump && <span className="term-tag term-tag-jump">经跳板</span>}
                      <span className="term-tag">{h.auth_type === 'key' ? '密钥' : '密码'}</span>
                    </span>
                    <span className="term-host-go">
                      {busy ? <Spinner size={15} /> : reason ? <span className="term-host-reason-short">不可用</span> : <CornerDownRight size={15} />}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </Modal>
      <HostAddressModal
        host={addressChoice?.host ?? null}
        onClose={() => setAddressChoice(null)}
        onSelect={(address) => {
          const target = addressChoice;
          setAddressChoice(null);
          if (target) void connectHost(target.host, target.fromHostsPage, address);
        }}
      />
    </div>
  );
}
