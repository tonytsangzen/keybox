import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Boxes,
  CircleAlert,
  Download,
  FileKey,
  FolderOpen,
  LockKeyhole,
  Pencil,
  RefreshCw,
  Route,
  Terminal,
  Trash2,
  Upload,
  Waypoints,
} from 'lucide-react';
import { api, ApiError } from '../api';
import type {
  HostInfo,
  KubeConfigDetail,
  KubeConfigInfo,
  KubeConfigObject,
  KubePodsResult,
  KubeScanCandidate,
  KubeScanResult,
  PodInfo,
} from '../types';
import {
  Alert,
  ConfirmDialog,
  EmptyState,
  Field,
  Modal,
  Spinner,
  cx,
  useToast,
} from '../components/ui';
import { formatDateTime } from '../lib/format';
import { formatBytes } from '../lib/sshFiles';
import { KubeconfigEditor } from '../components/KubeconfigEditor';

interface KubernetesPageProps {
  hosts: HostInfo[];
  kubeDir: string;
  onRefresh?: () => Promise<void>;
  onConnectPod: (cluster: KubeConfigInfo, pod: PodInfo, container: string) => void;
  openImportRequest?: boolean;
  onConsumeOpenImport?: () => void;
}

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

function actionableSet(scan: KubeScanResult | null): Set<string> {
  if (!scan) return new Set();
  return new Set(scan.candidates.filter((c) => c.valid && !c.imported).map((c) => c.filename));
}

function phaseTone(phase: string): string {
  switch (phase.toLowerCase()) {
    case 'running':
      return 'running';
    case 'pending':
      return 'pending';
    case 'failed':
      return 'failed';
    case 'succeeded':
      return 'succeeded';
    default:
      return 'unknown';
  }
}

function podAge(startTime: string): string {
  if (!startTime) return '—';
  const t = Date.parse(startTime);
  if (Number.isNaN(t)) return '—';
  const diff = Math.max(0, Math.floor((Date.now() - t) / 1000));
  if (diff < 60) return `${diff} 秒`;
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时`;
  return `${Math.floor(diff / 86400)} 天`;
}

function PodsPanel({
  cluster,
  onBack,
  onEditJump,
  onConnectPod,
}: {
  cluster: KubeConfigInfo;
  onBack: () => void;
  onEditJump: () => void;
  onConnectPod: (pod: PodInfo, container: string) => void;
}) {
  const [data, setData] = useState<KubePodsResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [containerChoice, setContainerChoice] = useState<Record<string, string>>({});

  const load = useCallback(
    async (silent = false) => {
      if (silent) setRefreshing(true);
      else setLoading(true);
      setError('');
      try {
        const res = await api.listKubePods(cluster.id);
        setData(res);
      } catch (e) {
        setError(errorText(e, '探测集群并获取 Pods 列表失败'));
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [cluster.id],
  );

  useEffect(() => {
    setData(null);
    setContainerChoice({});
    void load();
  }, [load, cluster.jump_host_id, cluster.server]);

  const connect = (pod: PodInfo) => {
    const key = `${pod.namespace}/${pod.name}`;
    const container = containerChoice[key] ?? pod.containers[0]?.name ?? '';
    onConnectPod(pod, container);
  };

  return (
    <div className="page-stack pods-page">
      <div className="card pods-header">
        <button type="button" className="btn btn-secondary btn-sm pods-back" onClick={onBack}>
          <ArrowLeft size={14} /> 返回集群
        </button>
        <div className="pods-header-main">
          <span className="kube-cluster-icon">
            <Boxes size={18} />
          </span>
          <div className="pods-header-text">
            <div className="pods-title-row">
              <h2>{cluster.name}</h2>
              <span className="kube-cluster-file mono">{cluster.filename}</span>
            </div>
            <div className="pods-sub">
              上下文 <strong>{cluster.current_context || '未设置'}</strong>
              {cluster.server && (
                <>
                  {' '}
                  · <span className="mono">{cluster.server}</span>
                </>
              )}
            </div>
          </div>
        </div>
        <div className="pods-header-actions">
          {cluster.jump_host ? (
            <span className="kube-cluster-jump is-on">
              <Waypoints size={12} /> 跳板机 · {cluster.jump_host.name}
            </span>
          ) : (
            <span className="kube-cluster-jump">
              <Route size={12} /> 直连
            </span>
          )}
          <button type="button" className="btn btn-secondary btn-sm" onClick={onEditJump}>
            <Waypoints size={13} /> 配置跳板机
          </button>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load(true)} disabled={refreshing || loading}>
            {refreshing ? <Spinner size={14} /> : <RefreshCw size={14} />} 刷新 Pods
          </button>
        </div>
      </div>

      {loading ? (
        <div className="card kube-empty-line">
          <Spinner size={15} /> 正在自动探测集群并取回 Pods 列表…
        </div>
      ) : error ? (
        <Alert
          kind="error"
          action={
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
              <RefreshCw size={13} /> 重试
            </button>
          }
        >
          {error}
        </Alert>
      ) : data ? (
        <>
          <div className="pods-summary">
            <span>
              <strong>{data.count}</strong> 个 Pod · 探测于 {formatDateTime(data.fetched_at)} · 耗时 {data.duration_ms} ms
            </span>
            {data.used_jump && (
              <span className="pods-tunnel-badge">
                <Waypoints size={12} /> 经跳板机隧道访问集群 API
              </span>
            )}
            {data.truncated && <span className="pods-truncated">输出已截断</span>}
          </div>
          {data.pods.length === 0 ? (
            <div className="card">
              <EmptyState
                compact
                icon={<Boxes size={22} />}
                title="集群中没有 Pod"
                description="当前所有命名空间中都没有 Pod；可在工作负载启动后点击「刷新 Pods」重新探测。"
              />
            </div>
          ) : (
            <div className="pod-grid">
              {data.pods.map((pod) => {
                const key = `${pod.namespace}/${pod.name}`;
                const tone = phaseTone(pod.phase);
                const selectedContainer = containerChoice[key] ?? pod.containers[0]?.name ?? '';
                return (
                  <article key={key} className="card pod-card" data-pod={key}>
                    <div className="pod-card-head">
                      <span className={cx('pod-phase-dot', `pod-tone-${tone}`)} />
                      <div className="pod-card-title">
                        <h3 title={pod.name}>{pod.name}</h3>
                        <span className="pod-ns">{pod.namespace}</span>
                      </div>
                      <span className={cx('pod-phase-pill', `pod-tone-${tone}`)}>{pod.phase}</span>
                    </div>
                    {pod.reason && (
                      <div className="pod-reason" title={pod.message || pod.reason}>
                        {pod.reason}
                        {pod.message ? `：${pod.message}` : ''}
                      </div>
                    )}
                    <div className="pod-meta-grid">
                      <span>
                        就绪 <strong>{pod.ready}</strong>
                      </span>
                      <span>
                        重启 <strong>{pod.restarts}</strong>
                      </span>
                      <span>
                        节点 <strong title={pod.node_name}>{pod.node_name || '—'}</strong>
                      </span>
                      <span>
                        Pod IP <strong className="mono">{pod.pod_ip || '—'}</strong>
                      </span>
                      <span>
                        运行 <strong>{podAge(pod.start_time)}</strong>
                      </span>
                      {pod.deletion_timestamp && <span className="pod-terminating">正在终止</span>}
                    </div>
                    {pod.containers.length > 0 && (
                      <div className="pod-containers">
                        {pod.containers.map((c) => (
                          <span
                            key={c.name}
                            className={cx('pod-container-chip', c.ready && 'is-ready')}
                            title={`${c.name}${c.image ? ` · ${c.image}` : ''} · ${c.state}${c.state_reason ? ` (${c.state_reason})` : ''} · 重启 ${c.restarts}`}
                          >
                            <i className={cx('pod-container-dot', c.ready && 'is-ready')} />
                            {c.name}
                            {c.restarts > 0 ? ` · ↻${c.restarts}` : ''}
                          </span>
                        ))}
                      </div>
                    )}
                    <div className="pod-card-actions">
                      {pod.containers.length > 1 ? (
                        <select
                          className="input pod-container-select"
                          value={selectedContainer}
                          onChange={(e) => setContainerChoice((prev) => ({ ...prev, [key]: e.target.value }))}
                          aria-label={`选择 ${pod.name} 的容器`}
                        >
                          {pod.containers.map((c) => (
                            <option key={c.name} value={c.name}>
                              {c.name}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <span className="pod-container-name">{pod.containers[0]?.name || '默认容器'}</span>
                      )}
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => connect(pod)}
                        title="在内建终端中直接连接 Pod（kubectl exec）"
                      >
                        <Terminal size={14} /> 连接
                      </button>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </>
      ) : null}
    </div>
  );
}

export function KubernetesPage({ hosts, kubeDir, onRefresh, onConnectPod, openImportRequest, onConsumeOpenImport }: KubernetesPageProps) {
  const toast = useToast();
  const [scan, setScan] = useState<KubeScanResult | null>(null);
  const [configs, setConfigs] = useState<KubeConfigInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [loadError, setLoadError] = useState('');

  const [importOpen, setImportOpen] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [importBusy, setImportBusy] = useState(false);

  const [bulkBusy, setBulkBusy] = useState(false);
  const [exportTarget, setExportTarget] = useState<KubeConfigInfo | null>(null);
  const [exportName, setExportName] = useState('');
  const [exportConflict, setExportConflict] = useState('');
  const [exportError, setExportError] = useState('');
  const [exportBusy, setExportBusy] = useState(false);

  const [deleting, setDeleting] = useState<KubeConfigInfo | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  const [jumpTarget, setJumpTarget] = useState<KubeConfigInfo | null>(null);
  const [jumpValue, setJumpValue] = useState('');
  const [jumpBusy, setJumpBusy] = useState(false);
  const [jumpError, setJumpError] = useState('');

  const [podsClusterId, setPodsClusterId] = useState<number | null>(null);

  const [editTarget, setEditTarget] = useState<KubeConfigInfo | null>(null);
  const [editDetail, setEditDetail] = useState<KubeConfigDetail | null>(null);
  const [editName, setEditName] = useState('');
  const [editJump, setEditJump] = useState('');
  const [editKube, setEditKube] = useState<KubeConfigObject | null>(null);
  const [editFormat, setEditFormat] = useState<'yaml' | 'json'>('yaml');
  const [editKubeDirty, setEditKubeDirty] = useState(false);
  const [editLoading, setEditLoading] = useState(false);
  const [editBusy, setEditBusy] = useState(false);
  const [editError, setEditError] = useState('');

  const jumpHosts = useMemo(() => hosts.filter((h) => h.is_jump), [hosts]);

  const loadAll = useCallback(async (silent = false, resetSelection = false) => {
    if (!silent) setLoading(true);
    setLoadError('');
    try {
      const [s, c] = await Promise.all([api.scanKube(), api.listKubeConfigs()]);
      setScan(s);
      setConfigs(c.configs);
      if (resetSelection) setSelected(actionableSet(s));
    } catch (e) {
      if (!silent) setLoadError(errorText(e, '无法读取 .kube 目录或保险箱中的 kubeconfig'));
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll(false, true);
  }, [loadAll]);

  const openImport = async () => {
    setImportOpen(true);
    setImportBusy(false);
    try {
      const s = await api.scanKube();
      setScan(s);
      setSelected(actionableSet(s));
    } catch (e) {
      toast({ kind: 'error', title: '扫描 .kube 目录失败', message: errorText(e, '请稍后重试') });
    }
  };

  const importRequestConsumedRef = useRef(false);
  useEffect(() => {
    if (!openImportRequest || importRequestConsumedRef.current) return;
    importRequestConsumedRef.current = true;
    void openImport();
    onConsumeOpenImport?.();
  }, [openImportRequest, onConsumeOpenImport]);

  const rescan = async () => {
    if (scanning) return;
    setScanning(true);
    try {
      const [s, c] = await Promise.all([api.scanKube(), api.listKubeConfigs()]);
      setScan(s);
      setConfigs(c.configs);
    } catch (e) {
      toast({ kind: 'error', title: '重新扫描失败', message: errorText(e, '请稍后重试') });
    } finally {
      setScanning(false);
    }
  };

  const candidates = scan?.candidates ?? [];
  const actionable = useMemo(() => candidates.filter((c) => c.valid && !c.imported), [candidates]);
  const allSelected = actionable.length > 0 && actionable.every((c) => selected.has(c.filename));

  const toggleCandidate = (filename: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(filename)) next.delete(filename);
      else next.add(filename);
      return next;
    });
  };

  const toggleAll = () => {
    setSelected(allSelected ? new Set() : new Set(actionable.map((c) => c.filename)));
  };

  const importSelected = async () => {
    if (importBusy || selected.size === 0) return;
    const filenames = Array.from(selected);
    setImportBusy(true);
    try {
      const res = await api.importKubeConfigs(filenames);
      const [s, c] = await Promise.all([api.scanKube(), api.listKubeConfigs()]);
      setScan(s);
      setConfigs(c.configs);
      setSelected(actionableSet(s));
      const parts: string[] = [];
      if (res.imported.length) parts.push(`新建 ${res.imported.length} 个集群入口`);
      if (res.updated.length) parts.push(`更新 ${res.updated.length} 个集群入口`);
      if (res.skipped.length) parts.push(`跳过 ${res.skipped.length} 个`);
      if (res.imported.length || res.updated.length) {
        toast({ kind: 'success', title: 'kubeconfig 已导入并生成集群卡片', message: parts.join('，') });
        setImportOpen(false);
      }
      if (res.skipped.length) {
        const detail = res.skipped
          .slice(0, 3)
          .map((sk) => `${sk.filename}：${sk.message}`)
          .join('；');
        toast({
          kind: 'warning',
          title: '部分文件未导入',
          message: `${detail}${res.skipped.length > 3 ? ` 等 ${res.skipped.length} 项` : ''}`,
        });
      }
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      toast({ kind: 'error', title: '导入 kubeconfig 失败', message: errorText(e, '请稍后重试') });
    } finally {
      setImportBusy(false);
    }
  };

  const openExport = (cfg: KubeConfigInfo) => {
    setExportTarget(cfg);
    setExportName(cfg.filename);
    setExportConflict('');
    setExportError('');
    setExportBusy(false);
  };

  const closeExport = () => {
    if (exportBusy) return;
    setExportTarget(null);
  };

  const doExport = async (overwrite: boolean) => {
    if (!exportTarget || exportBusy) return;
    const filename = exportName.trim();
    if (!filename) {
      setExportError('请填写导出文件名');
      return;
    }
    setExportBusy(true);
    setExportError('');
    try {
      const res = await api.exportKubeConfig(exportTarget.id, { filename, overwrite });
      toast({
        kind: 'success',
        title: res.unchanged ? '文件内容已是最新' : 'kubeconfig 已导出',
        message: res.path,
      });
      setExportTarget(null);
      const [s, c] = await Promise.all([api.scanKube(), api.listKubeConfigs()]);
      setScan(s);
      setConfigs(c.configs);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      if (e instanceof ApiError && e.code === 'file_exists') setExportConflict(e.message);
      else setExportError(errorText(e, '导出 kubeconfig 失败'));
    } finally {
      setExportBusy(false);
    }
  };

  const exportAll = async () => {
    if (bulkBusy || configs.length === 0) return;
    setBulkBusy(true);
    let exported = 0;
    let unchanged = 0;
    const conflicts: string[] = [];
    const failures: string[] = [];
    const ordered = [...configs].sort((a, b) => a.id - b.id);
    for (const cfg of ordered) {
      try {
        const res = await api.exportKubeConfig(cfg.id, {});
        if (res.unchanged) unchanged += 1;
        else exported += 1;
      } catch (e) {
        if (e instanceof ApiError && e.code === 'file_exists') conflicts.push(cfg.filename);
        else failures.push(`${cfg.filename}：${errorText(e, '导出失败')}`);
      }
    }
    try {
      const [s, c] = await Promise.all([api.scanKube(), api.listKubeConfigs()]);
      setScan(s);
      setConfigs(c.configs);
    } catch {
      /* keep previous state */
    }
    const doneNote = exported || unchanged ? `已导出 ${exported} 个、${unchanged} 个已是最新。` : '';
    if (conflicts.length > 0) {
      toast({
        kind: 'warning',
        title: '部分 kubeconfig 未导出',
        message: `${kubeDir} 中已存在不同内容的文件：${conflicts.join('、')}；请逐项导出并选择覆盖。${doneNote}`,
      });
    } else if (failures.length > 0) {
      toast({ kind: 'error', title: '部分 kubeconfig 导出失败', message: failures.slice(0, 3).join('；') });
    } else {
      toast({
        kind: 'success',
        title: '已导出全部 kubeconfig',
        message: `已导出 ${exported} 个，${unchanged} 个文件内容已是最新 → ${kubeDir}`,
      });
    }
    if (onRefresh) await onRefresh().catch(() => {});
    setBulkBusy(false);
  };

  const confirmDelete = async () => {
    if (!deleting || deleteBusy) return;
    setDeleteBusy(true);
    try {
      await api.deleteKubeConfig(deleting.id);
      toast({ kind: 'success', title: '已从保险库移除集群入口', message: `已移除「${deleting.name}」；本地 .kube 文件不受影响` });
      setDeleting(null);
      const [s, c] = await Promise.all([api.scanKube(), api.listKubeConfigs()]);
      setScan(s);
      setConfigs(c.configs);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      toast({ kind: 'error', title: '删除集群入口失败', message: errorText(e, '请稍后重试') });
    } finally {
      setDeleteBusy(false);
    }
  };

  const openJump = (cfg: KubeConfigInfo) => {
    setJumpTarget(cfg);
    setJumpValue(cfg.jump_host_id ? String(cfg.jump_host_id) : '');
    setJumpError('');
    setJumpBusy(false);
  };

  const saveJump = async () => {
    if (!jumpTarget || jumpBusy) return;
    setJumpBusy(true);
    setJumpError('');
    try {
      const res = await api.updateKubeConfigJump(jumpTarget.id, jumpValue ? Number(jumpValue) : null);
      setConfigs((prev) => prev.map((c) => (c.id === res.config.id ? res.config : c)));
      toast({
        kind: 'success',
        title: res.config.jump_host ? '已配置集群跳板机' : '已切换为直连',
        message: res.config.jump_host
          ? `${res.config.name} 将经跳板机「${res.config.jump_host.name}」访问集群 API`
          : `${res.config.name} 将直接访问 kubeconfig 中的集群地址`,
      });
      setJumpTarget(null);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      setJumpError(errorText(e, '保存跳板机配置失败'));
    } finally {
      setJumpBusy(false);
    }
  };

  const openEditEntry = async (cfg: KubeConfigInfo) => {
    setEditTarget(cfg);
    setEditDetail(null);
    setEditName(cfg.name);
    setEditJump(cfg.jump_host_id != null ? String(cfg.jump_host_id) : '');
    setEditKube(null);
    setEditFormat('yaml');
    setEditKubeDirty(false);
    setEditError('');
    setEditBusy(false);
    setEditLoading(true);
    try {
      const detail = await api.getKubeConfig(cfg.id);
      setEditDetail(detail);
      setEditName(detail.name);
      setEditJump(detail.jump_host_id != null ? String(detail.jump_host_id) : '');
      setEditKube(JSON.parse(JSON.stringify(detail.kubeconfig ?? {})) as KubeConfigObject);
      setEditFormat(detail.format === 'json' ? 'json' : 'yaml');
    } catch (e) {
      setEditError(errorText(e, '无法读取 kubeconfig 内容'));
    } finally {
      setEditLoading(false);
    }
  };

  const saveEditEntry = async () => {
    if (!editTarget || editBusy) return;
    const name = editName.trim();
    if (!name) {
      setEditError('请填写集群条目名称');
      return;
    }
    if (editKubeDirty && editKube) {
      const ctxs = Array.isArray(editKube.contexts) ? editKube.contexts : [];
      const cur = typeof editKube['current-context'] === 'string' ? editKube['current-context'] : '';
      if (ctxs.length > 0) {
        const names = ctxs.map((c) => (c && typeof c === 'object' && !Array.isArray(c) && typeof c.name === 'string' ? c.name : ''));
        if (!cur || !names.includes(cur)) {
          setEditError('请在 kubeconfig 中选择有效的当前上下文（current-context）');
          return;
        }
      }
    }
    setEditBusy(true);
    setEditError('');
    try {
      const res = await api.updateKubeConfig(editTarget.id, {
        name,
        jump_host_id: editJump ? Number(editJump) : null,
        ...(editKube && editKubeDirty ? { kubeconfig: editKube } : {}),
      });
      setConfigs((prev) => prev.map((c) => (c.id === res.config.id ? res.config : c)));
      toast({
        kind: 'success',
        title: '集群条目已更新',
        message: `${res.config.name} · 当前上下文 ${res.config.current_context || '未设置'}`,
      });
      setEditTarget(null);
      if (onRefresh) await onRefresh().catch(() => {});
    } catch (e) {
      setEditError(errorText(e, '保存集群条目失败'));
    } finally {
      setEditBusy(false);
    }
  };

  const activeCluster = podsClusterId != null ? configs.find((c) => c.id === podsClusterId) ?? null : null;
  useEffect(() => {
    if (podsClusterId != null && !loading && !activeCluster) setPodsClusterId(null);
  }, [podsClusterId, activeCluster, loading]);

  const displayDir = scan?.kube_dir ?? kubeDir;
  const jumpPreviewHost = jumpValue ? hosts.find((h) => String(h.id) === jumpValue) ?? null : null;
  const jumpChainText = jumpPreviewHost
    ? jumpPreviewHost.uses_jump && jumpPreviewHost.jump_chain.length > 0
      ? `${jumpPreviewHost.jump_chain.map((c) => c.name).join(' → ')} → ${jumpPreviewHost.name}`
      : jumpPreviewHost.name
    : '';

  const modals = (
    <>
      <Modal
        open={importOpen}
        title="导入 kubeconfig"
        subtitle={`从 .kube 目录（${displayDir}）选择文件导入，导入后每个 kubeconfig 会生成一个集群入口卡片。`}
        icon={<Upload size={20} />}
        onClose={() => {
          if (!importBusy) setImportOpen(false);
        }}
        width={700}
        dismissible={!importBusy}
        footer={
          <>
            {actionable.length > 0 && (
              <button type="button" className="link-btn mcp-import-selectall" onClick={toggleAll}>
                {allSelected ? '取消全选' : `全选可导入（${actionable.length}）`}
              </button>
            )}
            <button type="button" className="btn btn-secondary" onClick={() => setImportOpen(false)} disabled={importBusy}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void importSelected()}
              disabled={importBusy || selected.size === 0}
            >
              {importBusy ? <Spinner size={15} /> : <Upload size={15} />}
              {importBusy ? '正在导入…' : `导入所选${selected.size > 0 ? `（${selected.size}）` : ''}`}
            </button>
          </>
        }
      >
        <div className="kube-import-modal">
          <div className="kube-section-head">
            <div className="kube-section-title">
              <span className="kube-section-icon">
                <FolderOpen size={17} />
              </span>
              <div>
                <h3>从 .kube 目录导入</h3>
                <div className="kube-dir-path mono" title={displayDir}>
                  {displayDir}
                </div>
              </div>
            </div>
            <div className="kube-section-actions">
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => void rescan()} disabled={scanning}>
                {scanning ? <Spinner size={14} /> : <RefreshCw size={14} />} 重新扫描
              </button>
            </div>
          </div>
          {loading && !scan ? (
            <div className="kube-empty-line">
              <Spinner size={15} /> 正在扫描 .kube 目录…
            </div>
          ) : loadError ? (
            <Alert kind="error">{loadError}</Alert>
          ) : scan && !scan.exists ? (
            <div className="kube-dir-missing">
              <CircleAlert size={18} />
              <div>
                <strong>目录不存在：{scan.kube_dir}</strong>
                <span>可以先把 kubeconfig 文件放到该目录后重新扫描；也可以直接将保险箱中的 kubeconfig 导出到此处。</span>
              </div>
            </div>
          ) : candidates.length === 0 ? (
            <div className="kube-empty-line">.kube 目录中没有普通文件（缓存子目录与符号链接会被忽略）。</div>
          ) : (
            <div className="kube-candidates">
              {candidates.map((cand: KubeScanCandidate) => {
                const selectable = cand.valid && !cand.imported;
                return (
                  <label
                    key={cand.filename}
                    className={cx('kube-candidate', selected.has(cand.filename) && 'is-selected', cand.imported && 'is-imported')}
                  >
                    <input
                      type="checkbox"
                      className="check-input"
                      checked={selected.has(cand.filename)}
                      disabled={!selectable}
                      onChange={() => toggleCandidate(cand.filename)}
                      aria-label={`选择 ${cand.filename}`}
                    />
                    <FileKey size={17} className="kube-candidate-icon" />
                    <div className="kube-candidate-main">
                      <div className="kube-candidate-name">
                        <span>{cand.filename}</span>
                        {cand.imported ? (
                          <span className="kube-pill tone-moss">已导入</span>
                        ) : cand.update_available ? (
                          <span className="kube-pill tone-warn">将更新已有配置</span>
                        ) : !cand.valid ? (
                          <span className="kube-pill tone-muted">无法导入</span>
                        ) : (
                          <span className="kube-pill tone-steel">可导入</span>
                        )}
                      </div>
                      <div className="kube-candidate-sub">
                        {cand.valid ? (
                          <>
                            当前上下文 <strong>{cand.current_context || '未设置'}</strong> · {cand.clusters} 集群 / {cand.contexts} 上下文 / {cand.users} 用户
                            {cand.servers.length > 0 && (
                              <>
                                {' '}
                                · <span className="mono">{cand.servers[0]}</span>
                                {cand.servers.length > 1 ? ` 等 ${cand.servers.length} 个地址` : ''}
                              </>
                            )}
                          </>
                        ) : (
                          cand.reason || '文件内容不是有效的 kubeconfig'
                        )}
                      </div>
                    </div>
                    <div className="kube-candidate-meta">
                      <span className="mono">{formatBytes(cand.size)}</span>
                      <span>{formatDateTime(cand.mtime)}</span>
                    </div>
                  </label>
                );
              })}
            </div>
          )}
          <div className="kube-scan-foot">
            <LockKeyhole size={13} />
            <span>
              导入后会使用主密码以 AES-256-GCM 加密保存 kubeconfig 内容（含访问令牌、客户端证书与私钥），不会把明文写入数据库；原始文件保持不变。符号链接与缓存子目录不会被读取。
            </span>
          </div>
        </div>
      </Modal>

      <Modal
        open={editTarget !== null}
        title="编辑集群条目"
        subtitle={editTarget ? `kubeconfig 文件：${editTarget.filename} · 修改条目属性并逐项编辑 kubeconfig 配置` : undefined}
        icon={<Pencil size={20} />}
        onClose={() => {
          if (!editBusy) setEditTarget(null);
        }}
        width={880}
        dismissible={!editBusy}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setEditTarget(null)} disabled={editBusy}>
              取消
            </button>
            <button type="button" className="btn btn-primary" onClick={() => void saveEditEntry()} disabled={editBusy || editLoading}>
              {editBusy ? <Spinner size={15} /> : <Pencil size={15} />}
              {editBusy ? '正在保存…' : '保存修改'}
            </button>
          </>
        }
      >
        {editTarget && (
          <div className="form-sections">
            <div className="kube-edit-entry-grid">
              <Field label="条目名称" hint="显示在集群入口卡片上的名称，不影响 kubeconfig 文件名。">
                <input
                  className="input"
                  value={editName}
                  onChange={(e) => {
                    setEditName(e.target.value);
                    setEditError('');
                  }}
                  maxLength={100}
                  disabled={editBusy || editLoading}
                  aria-label="集群条目名称"
                />
              </Field>
              <Field label="SSH 跳板机" hint="与卡片上的「配置跳板机」相同；选择直连则直接访问当前上下文的集群地址。">
                <select
                  className="input"
                  value={editJump}
                  onChange={(e) => {
                    setEditJump(e.target.value);
                    setEditError('');
                  }}
                  disabled={editBusy || editLoading}
                  aria-label="编辑条目跳板机"
                >
                  <option value="">直连（不使用跳板机）</option>
                  {jumpHosts.map((h) => (
                    <option key={h.id} value={String(h.id)}>
                      {h.name} · {h.username}@{h.hostname}:{h.port}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            {jumpHosts.length === 0 && (
              <Alert kind="info">还没有标记为跳板机的主机。可先在「远程主机」中编辑一台主机并开启「将这台主机设为跳板机」。</Alert>
            )}
            {editDetail && editKubeDirty && (
              <Alert kind="info">已修改 kubeconfig 内容；保存后会重新生成配置文本并重新加密存储（集群 / 上下文 / 用户等字段会按结构化格式写出）。</Alert>
            )}
            {editLoading ? (
              <div className="kube-empty-line">
                <Spinner size={14} /> 正在读取并解析 kubeconfig 配置…
              </div>
            ) : editKube ? (
              <KubeconfigEditor
                value={editKube}
                format={editFormat}
                disabled={editBusy}
                onChange={(next) => {
                  setEditKube(next);
                  setEditKubeDirty(true);
                  setEditError('');
                }}
              />
            ) : null}
            {editError && <Alert kind="error">{editError}</Alert>}
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(jumpTarget)}
        title="配置集群跳板机"
        subtitle={jumpTarget ? `${jumpTarget.name} · ${jumpTarget.current_context || '未设置当前上下文'}` : undefined}
        icon={<Waypoints size={20} />}
        onClose={() => {
          if (!jumpBusy) setJumpTarget(null);
        }}
        width={560}
        dismissible={!jumpBusy}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setJumpTarget(null)} disabled={jumpBusy}>
              取消
            </button>
            <button type="button" className="btn btn-primary" onClick={() => void saveJump()} disabled={jumpBusy}>
              {jumpBusy ? <Spinner size={15} /> : <Waypoints size={15} />}
              {jumpBusy ? '正在保存…' : '保存跳板机配置'}
            </button>
          </>
        }
      >
        {jumpTarget && (
          <div className="form-sections">
            <div className="kube-jump-target-box">
              <span>目标集群 API</span>
              <code className="mono">{jumpTarget.server || '未从当前上下文解析到 server 地址'}</code>
            </div>
            <Field
              label="SSH 跳板机"
              hint="配置后，探测 Pods、连接 Pod 以及相关 kubectl 命令都会先通过所选主机的 SSH 隧道转发到集群 API（自动沿用该主机自身的多级跳板链）；选择「直连」则直接访问 kubeconfig 中的集群地址。"
            >
              <select
                className="input"
                value={jumpValue}
                onChange={(e) => {
                  setJumpValue(e.target.value);
                  setJumpError('');
                }}
                disabled={jumpBusy}
                aria-label="选择集群跳板机"
              >
                <option value="">直连（不使用跳板机）</option>
                {jumpHosts.map((h) => (
                  <option key={h.id} value={String(h.id)}>
                    {h.name} · {h.username}@{h.hostname}:{h.port}
                  </option>
                ))}
              </select>
            </Field>
            {jumpHosts.length === 0 && (
              <Alert kind="info">
                还没有标记为跳板机的主机。请先在「远程主机」中编辑一台主机并开启「将这台主机设为跳板机」，再回来为集群配置跳板机。
              </Alert>
            )}
            {jumpValue && jumpPreviewHost && (
              <div className="pf-preview">
                <div className="pf-preview-map">
                  访问路径：<code className="mono">本机 kubectl</code> → <code className="mono">{jumpChainText}</code> →{' '}
                  <code className="mono">{jumpTarget.server || '集群 API'}</code>
                </div>
                {jumpPreviewHost.uses_jump && (
                  <div className="pf-preview-via">
                    <Waypoints size={13} /> 跳板链：{jumpChainText}
                  </div>
                )}
              </div>
            )}
            {jumpError && <Alert kind="error">{jumpError}</Alert>}
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(exportTarget)}
        title="导出 kubeconfig 到 .kube"
        subtitle={
          exportTarget
            ? `${exportTarget.name} · ${exportTarget.current_context || '未设置当前上下文'} · ${exportTarget.clusters} 个集群`
            : undefined
        }
        icon={<Download size={20} />}
        onClose={closeExport}
        width={520}
        dismissible={!exportBusy}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={closeExport} disabled={exportBusy}>
              取消
            </button>
            {exportConflict ? (
              <button type="button" className="btn btn-primary" onClick={() => void doExport(true)} disabled={exportBusy}>
                {exportBusy ? <Spinner size={15} /> : <Download size={15} />}
                覆盖已有文件并导出
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void doExport(false)}
                disabled={exportBusy || !exportName.trim()}
              >
                {exportBusy ? <Spinner size={15} /> : <Download size={15} />}
                导出
              </button>
            )}
          </>
        }
      >
        {exportTarget && (
          <div className="form-sections">
            <Field
              label="导出文件名"
              hint={
                <>
                  将写入 <code className="mono">{kubeDir}/{exportName.trim() || '…'}</code>（权限 0600，不跟随符号链接）
                </>
              }
            >
              <input
                className="input mono"
                value={exportName}
                onChange={(e) => {
                  setExportName(e.target.value);
                  setExportConflict('');
                  setExportError('');
                }}
                maxLength={100}
                spellCheck={false}
                autoFocus
                disabled={exportBusy}
                aria-label="导出文件名"
              />
            </Field>
            {exportConflict && (
              <Alert kind="warning">
                <strong>{exportConflict}</strong>
                <div className="mt-4">覆盖会替换该路径下的普通文件；若不想覆盖，请修改导出文件名后重试。</div>
              </Alert>
            )}
            {exportError && <Alert kind="error">{exportError}</Alert>}
            <div className="export-facts">
              <div>
                <span className="mono">AES-GCM</span>
                <span>内容在保险库中始终加密保存</span>
              </div>
              <div>
                <span className="mono">0600</span>
                <span>导出文件仅当前用户可读写</span>
              </div>
              <div>
                <span className="mono">.kube</span>
                <span>目标目录不存在时会以 0700 自动创建</span>
              </div>
            </div>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(deleting)}
        danger
        busy={deleteBusy}
        icon={<Trash2 size={20} />}
        title="从保险库删除这个集群入口？"
        confirmLabel="删除集群入口"
        message={
          deleting ? (
            <div className="stack-12">
              <p>
                <strong>{deleting.name}</strong>（<span className="mono">{deleting.filename}</span> · {deleting.clusters} 个集群）将从 Keymaker 保险库中移除。
              </p>
              <p className="muted">只删除保险库中的加密记录，不会删除 .kube 目录中已存在或已导出的文件，也不会影响任何集群。</p>
            </div>
          ) : null
        }
        onConfirm={() => void confirmDelete()}
        onClose={() => {
          if (!deleteBusy) setDeleting(null);
        }}
      />
    </>
  );

  if (activeCluster) {
    return (
      <>
        <PodsPanel
          cluster={activeCluster}
          onBack={() => setPodsClusterId(null)}
          onEditJump={() => openJump(activeCluster)}
          onConnectPod={(pod, container) => onConnectPod(activeCluster, pod, container)}
        />
        {modals}
      </>
    );
  }

  return (
    <div className="page-stack">
      <div className="card pf-intro kube-cluster-intro">
        <span className="pf-intro-icon">
          <Boxes size={18} />
        </span>
        <div>
          <strong>Kubernetes 集群入口</strong>
          <p>
            从 <code>.kube</code> 目录导入 kubeconfig 后生成集群卡片，一个卡片代表一个集群入口；可为每个集群配置 SSH 跳板机。
            点击卡片进入 Pods 管理页面，自动探测并取回 Pods 列表生成卡片，可直接连接进入 Pod 终端。
          </p>
        </div>
      </div>

      <div className="page-actions">
        <div className="page-actions-info">
          <strong>{configs.length}</strong> 个集群入口
          {displayDir && (
            <span className="page-actions-sub">
              · .kube 目录 <code>{displayDir}</code>
            </span>
          )}
        </div>
        <div className="page-actions-right">
          {configs.length === 0 && (
            <>
              <button type="button" className="icon-btn" onClick={() => void rescan()} title="重新扫描 .kube 目录" aria-label="重新扫描 .kube 目录" disabled={scanning}>
                {scanning ? <Spinner size={15} /> : <RefreshCw size={16} />}
              </button>
              <button type="button" className="btn btn-primary" onClick={() => void openImport()}>
                <Upload size={15} /> 导入 kubeconfig
              </button>
            </>
          )}
          <button type="button" className="btn btn-secondary" onClick={() => void exportAll()} disabled={bulkBusy || configs.length === 0}>
            {bulkBusy ? <Spinner size={15} /> : <Download size={15} />} 全部导出
          </button>
        </div>
      </div>

      {loadError && <Alert kind="error">{loadError}</Alert>}

      {loading && configs.length === 0 ? (
        <div className="card kube-empty-line">
          <Spinner size={15} /> 正在读取集群入口…
        </div>
      ) : configs.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<Boxes size={26} />}
            title="还没有集群入口"
            description={
              scan && !scan.exists
                ? `.kube 目录不存在（${displayDir}），可以把 kubeconfig 放到该目录后点击「导入 kubeconfig」。`
                : '从 .kube 目录导入 kubeconfig 后即可生成集群入口卡片，并为每个集群配置跳板机、查看看板与连接 Pods。'
            }
            action={
              <button type="button" className="btn btn-primary" onClick={() => void openImport()}>
                <Upload size={15} /> 导入 kubeconfig
              </button>
            }
          />
        </div>
      ) : (
        <div className="kube-cluster-grid">
          {configs.map((cfg) => {
            const jump = cfg.jump_host;
            return (
              <article
                key={cfg.id}
                className="card kube-cluster-card"
                data-cluster-id={cfg.id}
                role="button"
                tabIndex={0}
                onClick={() => setPodsClusterId(cfg.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setPodsClusterId(cfg.id);
                  }
                }}
                aria-label={`进入集群 ${cfg.name} 的 Pods 管理`}
              >
                <div className="kube-cluster-head">
                  <span className="kube-cluster-icon">
                    <Boxes size={18} />
                  </span>
                  <div className="kube-cluster-title">
                    <h3>{cfg.name}</h3>
                    <span className="kube-cluster-file mono">{cfg.filename}</span>
                  </div>
                  <span className="kube-cluster-enter" title="查看 Pods">
                    <ArrowRight size={16} />
                  </span>
                </div>
                <div className="kube-cluster-rows">
                  <div className="kube-cluster-row">
                    <span>当前上下文</span>
                    <strong>{cfg.current_context || '未设置'}</strong>
                  </div>
                  <div className="kube-cluster-row">
                    <span>集群地址</span>
                    <code className="mono" title={cfg.server || undefined}>
                      {cfg.server || '—'}
                    </code>
                  </div>
                  <div className="kube-cluster-row">
                    <span>配置规模</span>
                    <span>
                      {cfg.clusters} 集群 / {cfg.contexts} 上下文 / {cfg.users} 用户
                    </span>
                  </div>
                </div>
                <div className="kube-cluster-badges">
                  {jump ? (
                    <span className="kube-cluster-jump is-on" title={`经跳板机 ${jump.name} 访问集群 API`}>
                      <Waypoints size={12} /> 跳板机 · {jump.name}
                    </span>
                  ) : (
                    <span className="kube-cluster-jump" title="直接访问 kubeconfig 中的集群地址">
                      <Route size={12} /> 直连
                    </span>
                  )}
                  <span className="kube-cluster-updated">更新于 {formatDateTime(cfg.updated_at)}</span>
                </div>
                <div className="kube-cluster-actions" onClick={(e) => e.stopPropagation()}>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => void openEditEntry(cfg)}>
                    <Pencil size={13} /> 编辑条目
                  </button>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => openJump(cfg)}>
                    <Waypoints size={13} /> 配置跳板机
                  </button>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => openExport(cfg)}>
                    <Download size={13} /> 导出
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm btn-ghost-danger kube-cluster-delete"
                    onClick={() => setDeleting(cfg)}
                    aria-label={`删除 ${cfg.name}`}
                    title="删除集群入口"
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
                <div className="kube-cluster-foot">
                  <span>点击卡片进入 Pods 管理 · 自动探测 Pods</span>
                  <span className="kube-cluster-go">
                    查看 Pods <ArrowRight size={13} />
                  </span>
                </div>
              </article>
            );
          })}
        </div>
      )}

      <div className="page-footnote">
        <LockKeyhole size={14} />
        <span>
          .kube 目录默认是 <code>~/.kube</code>（可用启动参数 <code>--kube-dir</code> 指定）。kubeconfig 常包含集群访问令牌或客户端私钥，Keymaker
          只在保险库中保存其 AES-256-GCM 密文，卡片仅展示摘要信息；Pod 探测与连接使用的临时 kubeconfig 仅在 Keymaker 内部生成（0600）并自动清理。删除保险库记录不会删除本机 .kube 中的文件。
        </span>
      </div>

      {modals}
    </div>
  );
}
