import type {
  AiChatReply,
  AiToolApproval,
  AiConfig,
  AiReviewAssessment,
  AiTestResult,
  AuditEntry,
  ConnectResult,
  DeployKeyResult,
  Deployment,
  HostGroup,
  HostInfo,
  HostMergeRequest,
  HostMergeResult,
  ImportResult,
  KubeConfigDetail,
  KubeConfigInfo,
  KubeConfigObject,
  KubeExportResult,
  KubeImportResult,
  KubePodsResult,
  KubeScanResult,
  McpAuthRequest,
  McpAutoRule,
  McpGrantList,
  McpInfo,
  KeyConfigBindInfo,
  KeyInfo,
  LocalListing,
  PortForwardInfo,
  PortForwardPayload,
  PasswordEntry,
  PasswordEntryPayload,
  PasswordGroup,
  PodConnectResult,
  PodSessionInfo,
  PortForwardRuntime,
  ProxyInfo,
  ProxyPayload,
  RemoteListing,
  RequestLogEntry,
  ScanResult,
  SecurityPolicies,
  SecurityPolicyModes,
  SecurityPolicyOverrides,
  SshHostImportResult,
  SshHostScan,
  SshSessionInfo,
  StagedUpload,
  Status,
  TestResult,
  TransferJobInfo,
} from './types';

const TOKEN_KEY = 'keybox.token';
let token = '';

export class ApiError extends Error {
  code: string;
  status: number;
  details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
    this.details = details;
  }
}

export function initToken(): boolean {
  const params = new URLSearchParams(window.location.search);
  const fromUrl = params.get('token');
  if (fromUrl) {
    token = fromUrl;
    try {
      sessionStorage.setItem(TOKEN_KEY, fromUrl);
    } catch {
      /* sessionStorage may be unavailable */
    }
    params.delete('token');
    const qs = params.toString();
    window.history.replaceState(null, '', window.location.pathname + (qs ? `?${qs}` : '') + window.location.hash);
    return true;
  }
  if (!token) {
    try {
      token = sessionStorage.getItem(TOKEN_KEY) ?? '';
    } catch {
      token = '';
    }
  }
  return Boolean(token);
}

export function hasToken(): boolean {
  return Boolean(token);
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api${path}`, {
      method,
      headers: {
        'X-Keybox-Token': token,
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0, 'network', '无法连接到本地 Keybox 服务');
  }
  let payload: {
    ok?: boolean;
    data?: T;
    error?: { code?: string; message?: string; details?: unknown };
  } | null = null;
  try {
    payload = await res.json();
  } catch {
    payload = null;
  }
  if (!res.ok || !payload?.ok) {
    const error = new ApiError(
      res.status,
      payload?.error?.code ?? (res.status === 401 ? 'unauthorized' : 'error'),
      payload?.error?.message ?? `请求失败（HTTP ${res.status}）`,
      payload?.error?.details,
    );
    throw error;
  }
  return payload.data as T;
}

export interface CreateKeyParams {
  name: string;
  type: string;
  passphrase?: string;
  generate_passphrase?: boolean;
  expires_in_seconds?: number | null;
  rotate_after_days?: number | null;
  comment?: string;
  notes?: string;
}

export interface RotateParams {
  passphrase_mode: 'preserve' | 'generate' | 'none' | 'custom';
  passphrase?: string;
  replace_deployments?: boolean;
  migrate_hosts?: boolean;
  rotate_after_days?: number | null;
  expires_in_seconds?: number | null;
}

export interface HostPayload {
  name: string;
  hostname: string;
  extra_ips?: string[];
  address_jumps?: Record<string, number | null>;
  address_proxies?: Record<string, number>;
  address_ports?: Record<string, number>;
  proxy_id?: number | null;
  port: number;
  username: string;
  auth_type: 'key' | 'password';
  key_id?: number | null;
  password?: string;
  sudo_password?: string | null;
  notes?: string;
  group_id?: number | null;
  is_jump?: boolean;
  ignore_known_hosts?: boolean;
  jump_host_id?: number | null;
  kind?: import('./types').HostKind;
  mac_address?: string;
}

export interface ImportResultData {
  imported: KeyInfo[];
  skipped: { path: string; code: string; message: string }[];
}

export interface SshUploadItem {
  upload_id?: string;
  local_path?: string;
  name?: string;
}

export const api = {
  status: () => request<Status>('GET', '/status'),

  setupVault: (password: string) => request<Status>('POST', '/vault/setup', { password }),
  unlockVault: (password: string) => request<Status>('POST', '/vault/unlock', { password }),
  lockVault: () => request<Status>('POST', '/vault/lock'),
  changeMasterPassword: (current_password: string, new_password: string) =>
    request<Status>('POST', '/vault/change-password', { current_password, new_password }),
  lockUi: () => request<Status>('POST', '/ui/lock', {}),
  unlockUi: (password: string) => request<Status>('POST', '/ui/unlock', { password }),
  unlockUiBiometric: (attestation?: string) =>
    request<Status>('POST', '/ui/unlock-biometric', attestation ? { biometric_attestation: attestation } : {}),
  unlockVaultBiometric: (attestation?: string) =>
    request<Status>('POST', '/vault/unlock-biometric', attestation ? { biometric_attestation: attestation } : {}),
  enableVaultBiometric: () => request<Status>('POST', '/vault/biometric/enable', {}),
  disableVaultBiometric: () => request<Status>('POST', '/vault/biometric/disable', {}),
  setUiSettings: (params: { auto_lock_seconds: number }) => request<Status>('PUT', '/ui/settings', params),

  listKeys: () => request<{ keys: KeyInfo[]; now: number }>('GET', '/keys'),
  getKey: (id: number) => request<KeyInfo>('GET', `/keys/${id}`),
  createKey: (params: CreateKeyParams) =>
    request<{ key: KeyInfo; generated_passphrase?: string }>('POST', '/keys', params),
  updateKey: (id: number, params: Record<string, unknown>) => request<KeyInfo>('PATCH', `/keys/${id}`, params),
  deleteKey: (id: number, force = false) =>
    request<{ deleted: boolean; warnings: string[] }>('DELETE', `/keys/${id}${force ? '?force=true' : ''}`),
  passphraseAction: (
    id: number,
    action: 'set' | 'generate' | 'clear' | 'verify',
    params: { passphrase?: string } = {},
  ) =>
    request<{ key: KeyInfo; generated_passphrase?: string; warnings: string[]; updated_deployments?: number }>(
      'POST',
      `/keys/${id}/passphrase`,
      { action, ...params },
    ),
  revealPassphrase: (id: number) =>
    request<{ passphrase: string }>('POST', `/keys/${id}/reveal-passphrase`),
  rotateKey: (id: number, params: RotateParams) =>
    request<{
      key: KeyInfo;
      generated_passphrase?: string;
      replaced_paths: string[];
      warnings: string[];
      migrated_hosts: number;
    }>('POST', `/keys/${id}/rotate`, params),
  revokeKey: (id: number, remove_deployments = true) =>
    request<{ key: KeyInfo; warnings: string[]; removed_paths: string[] }>('POST', `/keys/${id}/revoke`, {
      remove_deployments,
    }),
  exportKey: (id: number, params: { filename?: string; overwrite?: boolean; config_only?: boolean } = {}) =>
    request<{ key: KeyInfo; deployment: Deployment; warnings: string[]; config: KeyConfigBindInfo }>(
      'POST',
      `/keys/${id}/export`,
      params,
    ),
  removeDeployment: (keyId: number, depId: number, force = false) =>
    request<{ removed: boolean; warnings: string[]; key: KeyInfo }>(
      'DELETE',
      `/keys/${keyId}/deployments/${depId}${force ? '?force=true' : ''}`,
    ),

  scanSsh: () => request<ScanResult>('GET', '/ssh/scan'),
  importKeys: (params: { paths: string[]; names?: Record<string, string>; passphrases?: Record<string, string> }) =>
    request<ImportResultData>('POST', '/ssh/import', params),
  scanSshHosts: () => request<SshHostScan>('GET', '/ssh/hosts/scan'),
  importSshHosts: (params: {
    items: { source: string; alias: string }[];
    import_keys?: boolean;
    passphrases?: Record<string, string>;
    group_id?: number;
  }) => request<SshHostImportResult>('POST', '/ssh/hosts/import', params),

  listHosts: () => request<{ hosts: HostInfo[]; groups: HostGroup[]; now: number }>('GET', '/hosts'),
  createHost: (params: HostPayload) =>
    request<{ host: HostInfo; merged?: boolean; merged_ids?: number[]; merged_names?: string[]; merged_into?: number }>(
      'POST',
      '/hosts',
      params,
    ),
  updateHost: (id: number, params: Partial<HostPayload>) =>
    request<{ host: HostInfo; merged?: boolean; merged_ids?: number[]; merged_names?: string[]; merged_into?: number }>(
      'PATCH',
      `/hosts/${id}`,
      params,
    ),
  deleteHost: (id: number) => request<{ deleted: boolean }>('DELETE', `/hosts/${id}`),
  revealHostPassword: (id: number) => request<{ password: string }>('POST', `/hosts/${id}/reveal-password`),
  testHost: (id: number) => request<TestResult>('POST', `/hosts/${id}/test`),
  connectHost: (id: number, params: { address?: string } = {}) =>
    request<ConnectResult>('POST', `/hosts/${id}/connect`, params),
  deployKeyToHost: (hostId: number, params: { key_id: number; password?: string; bind_host?: boolean }) =>
    request<DeployKeyResult>('POST', `/hosts/${hostId}/deploy-key`, params),

  listHostMergeRequests: () =>
    request<{ requests: HostMergeRequest[]; now: number }>('GET', '/hosts/merge-requests'),
  approveHostMergeRequest: (id: string) =>
    request<HostMergeResult>('POST', `/hosts/merge-requests/${id}/approve`, {}),
  dismissHostMergeRequest: (id: string) =>
    request<{ dismissed: boolean; request_id: string }>('POST', `/hosts/merge-requests/${id}/dismiss`, {}),

  listHostGroups: () => request<{ groups: HostGroup[] }>('GET', '/host-groups'),
  createHostGroup: (name: string) => request<{ group: HostGroup }>('POST', '/host-groups', { name }),
  renameHostGroup: (id: number, name: string) => request<{ group: HostGroup }>('PATCH', `/host-groups/${id}`, { name }),
  deleteHostGroup: (id: number) =>
    request<{ deleted: boolean; moved_hosts: number }>('DELETE', `/host-groups/${id}`),
  setGroupJumpHost: (groupId: number, jumpHostId: number | null) =>
    request<{
      assigned: number;
      skipped: { host_id: number; name: string; code: string; message: string }[];
      group: HostGroup;
      hosts: HostInfo[];
    }>('POST', `/host-groups/${groupId}/jump-host`, { jump_host_id: jumpHostId }),

  assignHostsToGroup: (groupId: number, hostIds: number[]) =>
    request<{
      assigned: number;
      skipped: { host_id: number | null; code: string; message: string }[];
      group: HostGroup;
      hosts: HostInfo[];
    }>('POST', `/host-groups/${groupId}/hosts`, { host_ids: hostIds }),

  sshCreateSession: (params: { host_id: number; address?: string; cols?: number; rows?: number; connect_id?: string }) =>
    request<SshSessionInfo>('POST', '/ssh/sessions', params),
  sshCancelSessionConnect: (connect_id: string) =>
    request<{ cancelled: boolean }>('POST', '/ssh/sessions/cancel', { connect_id }),
  sshListSessions: () => request<{ sessions: SshSessionInfo[] }>('GET', '/ssh/sessions'),
  listHostKeyRequests: () =>
    request<{ requests: import('./types').HostKeyRequest[]; now: number }>('GET', '/ssh/host-key-requests'),
  approveHostKeyRequest: (id: string) =>
    request<{ id: string; decision: string; hostname: string; port: number; fingerprint: string }>(
      'POST',
      `/ssh/host-key-requests/${id}/approve`,
      {},
    ),
  denyHostKeyRequest: (id: string) =>
    request<{ id: string; decision: string }>('POST', `/ssh/host-key-requests/${id}/deny`, {}),
  sshGetSession: (id: string) => request<SshSessionInfo>('GET', `/ssh/sessions/${id}`),
  sshCloseSession: (id: string) => request<{ closed: boolean }>('DELETE', `/ssh/sessions/${id}`),
  sshInput: (id: string, bytes: Uint8Array) =>
    request<{ accepted: boolean }>('POST', `/ssh/sessions/${id}/input`, { data: bytesToBase64(bytes) }),
  sshResize: (id: string, cols: number, rows: number) =>
    request<{ resized: boolean }>('POST', `/ssh/sessions/${id}/resize`, { cols, rows }),
  sshListRemote: (id: string, path = '') =>
    request<RemoteListing>('GET', `/ssh/sessions/${id}/files${path ? `?path=${encodeURIComponent(path)}` : ''}`),
  sshMkdir: (id: string, path: string) =>
    request<{ path: string; created: boolean }>('POST', `/ssh/sessions/${id}/files/mkdir`, { path }),
  sshStartUpload: (id: string, params: { remote_dir: string; items: SshUploadItem[] }) =>
    request<TransferJobInfo>('POST', `/ssh/sessions/${id}/transfers/upload`, params),
  sshStartDownload: (id: string, params: { local_dir: string; items: { remote_path: string }[] }) =>
    request<TransferJobInfo>('POST', `/ssh/sessions/${id}/transfers/download`, params),
  sshListTransfers: (id: string) => request<{ jobs: TransferJobInfo[]; now: number }>('GET', `/ssh/sessions/${id}/transfers`),
  sshCancelTransfer: (id: string, jobId: string) =>
    request<TransferJobInfo>('POST', `/ssh/sessions/${id}/transfers/${jobId}/cancel`, {}),
  sshListLocal: (path = '') =>
    request<LocalListing>('GET', `/ssh/local/files${path ? `?path=${encodeURIComponent(path)}` : ''}`),

  scanKube: () => request<KubeScanResult>('GET', '/kube/scan'),
  listKubeConfigs: () => request<{ configs: KubeConfigInfo[]; kube_dir: string; now: number }>('GET', '/kube/configs'),
  importKubeConfigs: (filenames: string[]) => request<KubeImportResult>('POST', '/kube/configs/import', { filenames }),
  exportKubeConfig: (id: number, params: { filename?: string; overwrite?: boolean } = {}) =>
    request<KubeExportResult>('POST', `/kube/configs/${id}/export`, params),
  getKubeConfig: (id: number) => request<KubeConfigDetail>('GET', `/kube/configs/${id}`),
  updateKubeConfig: (id: number, params: { name?: string; current_context?: string; jump_host_id?: number | null; kubeconfig?: KubeConfigObject }) =>
    request<{ config: KubeConfigInfo }>('PATCH', `/kube/configs/${id}`, params),
  updateKubeConfigJump: (id: number, jump_host_id: number | null) =>
    request<{ config: KubeConfigInfo }>('PATCH', `/kube/configs/${id}`, { jump_host_id }),
  listKubePods: (id: number) => request<KubePodsResult>('GET', `/kube/configs/${id}/pods`),
  connectKubePod: (
    id: number,
    params: { namespace: string; pod: string; container?: string; print_only?: boolean },
  ) => request<PodConnectResult>('POST', `/kube/configs/${id}/pods/connect`, params),
  createPodSession: (clusterId: number, params: { namespace: string; pod: string; container?: string; cols?: number; rows?: number }) =>
    request<PodSessionInfo>('POST', `/kube/configs/${clusterId}/pods/sessions`, params),
  getPodSession: (id: string) => request<PodSessionInfo>('GET', `/kube/pod-sessions/${id}`),
  closePodSession: (id: string) => request<{ closed: boolean }>('DELETE', `/kube/pod-sessions/${id}`),
  podSessionInput: (id: string, bytes: Uint8Array) =>
    request<{ accepted: boolean }>('POST', `/kube/pod-sessions/${id}/input`, { data: bytesToBase64(bytes) }),
  podSessionResize: (id: string, cols: number, rows: number) =>
    request<{ resized: boolean }>('POST', `/kube/pod-sessions/${id}/resize`, { cols, rows }),
  deleteKubeConfig: (id: number) => request<{ deleted: boolean }>('DELETE', `/kube/configs/${id}`),

  listPortForwards: () => request<{ forwards: PortForwardInfo[]; now: number }>('GET', '/port-forwards'),
  createPortForward: (params: PortForwardPayload) => request<{ forward: PortForwardInfo }>('POST', '/port-forwards', params),
  updatePortForward: (id: number, params: Partial<PortForwardPayload>) =>
    request<{ forward: PortForwardInfo }>('PATCH', `/port-forwards/${id}`, params),
  deletePortForward: (id: number) => request<{ deleted: boolean }>('DELETE', `/port-forwards/${id}`),

  listPasswords: () => request<{ entries: PasswordEntry[]; count: number; now: number }>('GET', '/passwords'),
  createPassword: (params: PasswordEntryPayload) =>
    request<{ entry: PasswordEntry }>('POST', '/passwords', params),
  updatePassword: (id: number, params: Partial<PasswordEntryPayload>) =>
    request<{ entry: PasswordEntry }>('PATCH', `/passwords/${id}`, params),
  deletePassword: (id: number) => request<{ deleted: boolean; id: number }>('DELETE', `/passwords/${id}`),
  revealPassword: (id: number, password: string) =>
    request<{ id: number; password: string }>('POST', `/passwords/${id}/reveal`, { password }),
  listPasswordGroups: () => request<{ groups: PasswordGroup[] }>('GET', '/password-groups'),
  createPasswordGroup: (name: string) => request<{ group: PasswordGroup }>('POST', '/password-groups', { name }),
  renamePasswordGroup: (id: number, name: string) =>
    request<{ group: PasswordGroup }>('PATCH', `/password-groups/${id}`, { name }),
  deletePasswordGroup: (id: number) =>
    request<{ deleted: boolean; moved_entries: number }>('DELETE', `/password-groups/${id}`),
  assignPasswordsToGroup: (id: number, entry_ids: number[]) =>
    request<{ assigned: number; skipped: unknown[]; group: PasswordGroup; entries: PasswordEntry[] }>(
      'POST',
      `/password-groups/${id}/entries`,
      { entry_ids },
    ),
  listProxies: () => request<{ proxies: ProxyInfo[]; count: number; now: number }>('GET', '/proxies'),
  createProxy: (params: ProxyPayload) => request<{ proxy: ProxyInfo }>('POST', '/proxies', params),
  updateProxy: (id: number, params: Partial<ProxyPayload>) =>
    request<{ proxy: ProxyInfo }>('PATCH', `/proxies/${id}`, params),
  deleteProxy: (id: number) => request<{ deleted: boolean; id: number }>('DELETE', `/proxies/${id}`),
  getNetworkSettings: () => request<import('./types').NetworkSettings>('GET', '/network/settings'),
  saveNetworkSettings: (params: {
    global_jump_host_id?: number | null;
    skip_proxy_for_local_network?: boolean;
    use_system_proxy?: boolean;
  }) => request<import('./types').NetworkSettings>('PUT', '/network/settings', params),
  getSshTakeoverStatus: () => request<import('./types').SshTakeoverStatus>('GET', '/ssh-takeover/status'),
  enableSshTakeover: () =>
    request<{
      config: {
        enabled: boolean;
        updated: boolean;
        path: string;
        entries: Array<{ host_id: number; host_name: string; alias: string; action: string }>;
        removed_paths: string[];
        warnings: string[];
      };
      warnings: string[];
      removed_paths: string[];
      status: import('./types').SshTakeoverStatus;
    }>('POST', '/ssh-takeover/enable', {}),
  disableSshTakeover: () =>
    request<{
      config: { enabled: boolean; updated: boolean; path: string; warnings: string[] };
      warnings: string[];
      status: import('./types').SshTakeoverStatus;
    }>('POST', '/ssh-takeover/disable', {}),
  listSshTakeoverRequests: () =>
    request<{ requests: import('./types').SshTakeoverRequest[]; now: number }>('GET', '/ssh-takeover/requests'),
  approveSshTakeoverRequest: (id: string) =>
    request<{ id: string; decision: string; host_id: number; host_name: string }>(
      'POST',
      `/ssh-takeover/requests/${id}/approve`,
      {},
    ),
  denySshTakeoverRequest: (id: string) =>
    request<{ id: string; decision: string }>('POST', `/ssh-takeover/requests/${id}/deny`, {}),
  getHostProbeSettings: () => request<import('./types').HostProbeSettings>('GET', '/host-probe/settings'),
  saveHostProbeSettings: (params: { enabled: boolean }) =>
    request<import('./types').HostProbeSettings>('PUT', '/host-probe/settings', params),
  getSecurityPolicies: () => request<SecurityPolicies>('GET', '/security-policies'),
  saveGlobalSecurityPolicy: (policy: SecurityPolicyModes & { ssh_mode?: import('./types').SecurityPolicyMode }) =>
    request<SecurityPolicies>('PUT', '/security-policies/global', policy),
  saveGroupSecurityPolicy: (
    id: number,
    overrides: SecurityPolicyOverrides & { ssh_mode?: import('./types').SecurityPolicyMode | null },
  ) => request<SecurityPolicies>('PUT', `/security-policies/groups/${id}`, overrides),
  saveHostSecurityPolicy: (
    id: number,
    overrides: SecurityPolicyOverrides & { ssh_mode?: import('./types').SecurityPolicyMode | null },
  ) => request<SecurityPolicies>('PUT', `/security-policies/hosts/${id}`, overrides),
  startPortForward: (id: number) => request<PortForwardRuntime>('POST', `/port-forwards/${id}/start`, {}),
  stopPortForward: (id: number) => request<PortForwardRuntime>('POST', `/port-forwards/${id}/stop`, {}),

  mcpInfo: () => request<McpInfo>('GET', '/mcp/info'),
  listMcpRequests: () => request<{ requests: McpAuthRequest[] }>('GET', '/mcp/requests'),
  approveMcpRequest: (
    id: string,
    params: {
      ttl_seconds?: number;
      auto_approve?: boolean;
      auto_approve_seconds?: number;
      auto_approve_allow_low_risk?: boolean;
      auto_approve_allow_high_risk?: boolean;
    } = {},
  ) =>
    request<{ grant: McpGrantList['grants'][number]; request: McpAuthRequest; auto_rule?: McpAutoRule | null; auto_approved_queued?: number }>(
      'POST',
      `/mcp/requests/${id}/approve`,
      params,
    ),
  denyMcpRequest: (id: string) => request<{ denied: boolean; request: McpAuthRequest }>('POST', `/mcp/requests/${id}/deny`, {}),
  listMcpGrants: () => request<McpGrantList>('GET', '/mcp/grants'),
  extendMcpGrant: (id: string, params: { extend_seconds: number }) =>
    request<{ extended: boolean; extend_seconds: number; grant: McpGrantList['grants'][number]; now: number }>(
      'POST',
      `/mcp/grants/${id}/extend`,
      params,
    ),
  revokeMcpGrant: (id: string) => request<{ revoked: boolean; grant_id: string }>('DELETE', `/mcp/grants/${id}`),
  listMcpAgents: () => request<{ endpoint: string; agents: import('./types').McpAgentInfo[] }>('GET', '/mcp/agents'),
  injectMcpAgent: (agentId: string) =>
    request<import('./types').McpAgentInjectResponse>('POST', '/mcp/agents/inject', { agent_id: agentId }),
  injectMcpDetected: () =>
    request<import('./types').McpAgentInjectResponse>('POST', '/mcp/agents/inject', { all_detected: true }),
  listMcpAutoRules: () => request<{ rules: McpAutoRule[]; now: number }>('GET', '/mcp/auto-rules'),
  extendMcpAutoRule: (id: string, params: { extend_seconds: number }) =>
    request<{ extended: boolean; extend_seconds: number; rule: McpAutoRule; now: number }>(
      'POST',
      `/mcp/auto-rules/${id}/extend`,
      params,
    ),
  revokeMcpAutoRule: (id: string) => request<{ revoked: boolean; rule_id: string }>('DELETE', `/mcp/auto-rules/${id}`),

  listAudit: (limit = 150) => request<{ entries: AuditEntry[]; now: number }>('GET', `/audit?limit=${limit}`),
  listRequestLog: (limit = 200) => request<{ entries: RequestLogEntry[]; now: number }>('GET', `/audit/requests?limit=${limit}`),

  aiGetConfig: () => request<AiConfig>('GET', '/ai/config'),
  aiSaveConfig: (params: {
    enabled: boolean;
    base_url: string;
    model: string;
    api_key?: string;
    clear_api_key?: boolean;
    temperature: number;
    timeout_seconds: number;
    security_review_enabled: boolean;
  }) => request<AiConfig>('PUT', '/ai/config', params),
  aiTestConnection: () => request<AiTestResult>('POST', '/ai/test', {}),
  aiChat: (params: {
    messages: { role: 'user' | 'assistant'; content: string }[];
    context?: Record<string, string>;
    tool_approval_token?: string;
    terminal_tool?:
      | { kind: 'ssh'; host_id: number }
      | { kind: 'pod'; cluster_id: number; namespace: string; pod: string; container?: string };
  }) => request<AiChatReply>('POST', '/ai/chat', params),
  aiToolApprovalStatus: (token: string) =>
    request<AiToolApproval>('GET', `/ai/tool-approvals?token=${encodeURIComponent(token)}`),
  aiDecideToolApproval: (token: string, id: string, decision: 'approve' | 'deny') =>
    request<{ id: string; decision: string }>('POST', '/ai/tool-approvals/decision', { token, id, decision }),
  aiReview: (params: {
    kind?: string;
    command?: string;
    commands?: unknown;
    context?: Record<string, unknown>;
    duration_seconds?: number;
  }) => request<AiReviewAssessment>('POST', '/ai/review', params),
};

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

async function parseRawEnvelope<T>(res: Response): Promise<T> {
  let payload: { ok?: boolean; data?: T; error?: { code?: string; message?: string } } | null = null;
  try {
    payload = await res.json();
  } catch {
    payload = null;
  }
  if (!res.ok || !payload?.ok) {
    throw new ApiError(
      res.status,
      payload?.error?.code ?? (res.status === 401 ? 'unauthorized' : 'error'),
      payload?.error?.message ?? `请求失败（HTTP ${res.status}）`,
    );
  }
  return payload.data as T;
}

// Raw SSE stream for a terminal session (fetch keeps the auth header and supports abort).
export async function openSshStream(id: string, signal: AbortSignal): Promise<Response> {
  let res: Response;
  try {
    res = await fetch(`/api/ssh/sessions/${id}/stream`, {
      method: 'GET',
      headers: { 'X-Keybox-Token': token, Accept: 'text/event-stream' },
      signal,
      cache: 'no-store',
    });
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e;
    throw new ApiError(0, 'network', '无法连接到本地 Keybox 服务');
  }
  if (!res.ok) {
    await parseRawEnvelope<unknown>(res).catch((err) => {
      throw err;
    });
    throw new ApiError(res.status, 'error', `SSH 流连接失败（HTTP ${res.status}）`);
  }
  if (!res.body) throw new ApiError(res.status, 'error', 'SSH 流没有响应内容');
  return res;
}

// Raw SSE stream for a built-in Pod terminal session (kubectl exec over PTY).
export async function openPodStream(id: string, signal: AbortSignal): Promise<Response> {
  let res: Response;
  try {
    res = await fetch(`/api/kube/pod-sessions/${id}/stream`, {
      method: 'GET',
      headers: { 'X-Keybox-Token': token, Accept: 'text/event-stream' },
      signal,
      cache: 'no-store',
    });
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e;
    throw new ApiError(0, 'network', '无法连接到本地 Keybox 服务');
  }
  if (!res.ok) {
    await parseRawEnvelope<unknown>(res).catch((err) => {
      throw err;
    });
    throw new ApiError(res.status, 'error', `Pod 终端流连接失败（HTTP ${res.status}）`);
  }
  if (!res.body) throw new ApiError(res.status, 'error', 'Pod 终端流没有响应内容');
  return res;
}

// Streams a browser File into Keybox's temp staging area (used for drag-and-drop uploads).
export async function stageSshUpload(file: File, name: string): Promise<StagedUpload> {
  let res: Response;
  try {
    res = await fetch('/api/ssh/uploads', {
      method: 'POST',
      headers: {
        'X-Keybox-Token': token,
        'X-Keybox-Filename': encodeURIComponent(name),
        'Content-Type': 'application/octet-stream',
      },
      body: file,
    });
  } catch {
    throw new ApiError(0, 'network', '无法连接到本地 Keybox 服务');
  }
  return parseRawEnvelope<StagedUpload>(res);
}

export type { ImportResult, TestResult };
