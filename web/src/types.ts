export interface Counts {
  keys: number;
  active_keys: number;
  ephemeral_active: number;
  hosts: number;
  deployments: number;
}

export interface Status {
  version: string;
  initialized: boolean;
  unlocked: boolean;
  ui_locked: boolean;
  auto_lock_seconds: number;
  host_probe_interval_seconds: number;
  biometric_available: boolean;
  biometric_vault_enabled: boolean;
  ssh_dir: string;
  kube_dir: string;
  data_dir: string;
  now: number;
  counts: Counts;
}

export type KeyStatus = 'active' | 'expired' | 'revoked' | 'rotated';

export interface Deployment {
  id: number;
  key_id: number;
  path: string;
  public_path: string;
  exported_at: number;
  state: 'ok' | 'modified' | 'missing';
}

export interface KeyInfo {
  id: number;
  name: string;
  type_id: string;
  type_label: string;
  bits: number;
  comment: string;
  public_key: string;
  fingerprint: string;
  has_passphrase: boolean;
  passphrase_known: boolean;
  is_ephemeral: boolean;
  status: KeyStatus;
  created_at: number;
  expires_at: number | null;
  rotate_after_days: number | null;
  rotate_due_at: number | null;
  rotation_due: boolean;
  rotated_from: number | null;
  replaced_by: number | null;
  last_used_at: number | null;
  revoked_at: number | null;
  notes: string;
  deployments: Deployment[];
  generated_passphrase?: string;
}

export interface HostKeySummary {
  id: number;
  name: string;
  type_id: string;
  type_label: string;
  status: KeyStatus;
  active: boolean;
  fingerprint: string;
}

export interface HostGroup {
  id: number;
  name: string;
  created_at: number;
  host_count: number;
}

export type HostKind = 'standard' | 'kubernetes';

export interface HostInfo {
  id: number;
  name: string;
  hostname: string;
  port: number;
  username: string;
  auth_type: 'key' | 'password';
  key_id: number | null;
  key: HostKeySummary | null;
  has_password: boolean;
  has_sudo_password: boolean;
  notes: string;
  kind: HostKind;
  mac_address: string;
  created_at: number;
  updated_at: number;
  last_connected_at: number | null;
  group_id: number | null;
  group: { id: number; name: string } | null;
  activity: 'active' | 'history' | 'never';
  is_jump: boolean;
  jump_host_id: number | null;
  jump_host: { id: number; name: string } | null;
  jump_chain: JumpChainHop[];
  jump_spec: string | null;
  uses_jump: boolean;
  jump_error: string | null;
  jump_dependent_count: number;
  probe: {
    status: 'unknown' | 'ok' | 'failed';
    at: number | null;
    latency_ms: number | null;
    error: string;
    banner: string;
  };
}

export interface HostMergeRequest {
  id: string;
  host_id: number;
  host_name: string;
  duplicate_ids: number[];
  duplicate_names: string[];
  mac_address: string;
  created_at: number;
}

export interface HostMergeResult {
  request_id: string;
  merged: boolean;
  survivor_id: number;
  merged_ids: number[];
  merged_names: string[];
  host: HostInfo;
}

export interface JumpChainHop {
  host_id: number;
  name: string;
  username: string;
  hostname: string;
  port: number;
  target: string;
  is_jump: boolean;
}

export interface ScanCandidate {
  filename: string;
  path: string;
  type_id: string;
  type_label: string;
  bits: number;
  fingerprint: string;
  public_key: string;
  encrypted: boolean;
  cipher: string;
  comment: string;
  imported: boolean;
  key_id: number | null;
  key_name: string | null;
  key_status: KeyStatus | null;
}

export interface ScanResult {
  ssh_dir: string;
  exists: boolean;
  candidates: ScanCandidate[];
}

export interface AuditEntry {
  id: number;
  ts: number;
  action: string;
  entity_type: string;
  entity_id: number | null;
  subject: string;
  detail: string;
}

export interface RequestLogEntry {
  id: number;
  ts: number;
  duration_ms: number;
  status: number;
  source: 'ui' | 'mcp' | string;
  method: string;
  path: string;
  query: string;
  operation: string;
  client: string;
  payload: string;
  error_code: string;
  error_message: string;
}

export interface TestResult {
  ok: boolean;
  latency_ms: number;
  banner: string;
  error: string;
  host: HostInfo;
}

export interface ImportResult {
  imported: KeyInfo[];
  skipped: { path: string; code: string; message: string }[];
}


export interface SshHostCandidate {
  source: 'config' | 'known_hosts';
  alias: string;
  name: string;
  hostname: string;
  port: number;
  username: string;
  identity_file: string;
  identity_file_label: string;
  key_action: 'bound' | 'will_import' | 'none' | 'external';
  key_encrypted: boolean;
  key_id: number | null;
  key_name: string | null;
  key_status: KeyStatus | null;
  key_active: boolean;
  imported: boolean;
  existing_host_id: number | null;
  existing_host_name: string | null;
}

export interface SshHostScan {
  ssh_dir: string;
  config_exists: boolean;
  config_path: string;
  known_hosts_exists: boolean;
  known_hosts_path: string;
  candidates: SshHostCandidate[];
  counts: { total: number; imported: number; importable: number; config: number; known_hosts: number };
}

export interface SshHostImportResult {
  imported: HostInfo[];
  skipped: { source: string; alias: string; code: string; message: string }[];
  imported_keys: KeyInfo[];
  warnings: string[];
}

export interface ConnectResult {
  ok: boolean;
  host_id: number;
  command: string;
  method: string;
  terminal: string;
  warnings: string[];
}

export type Page = 'dashboard' | 'keys' | 'hosts' | 'kubernetes' | 'forwards' | 'terminal' | 'mcp' | 'ai' | 'audit' | 'settings';

export interface SshSessionInfo {
  id: string;
  host_id: number;
  host_name: string;
  hostname: string;
  username: string;
  port: number;
  status: 'connected' | 'closed' | 'error';
  exit_code: number;
  error: string;
  created_at: number;
  cols: number;
  rows: number;
}

export interface RemoteEntry {
  name: string;
  path: string;
  type: 'dir' | 'file' | 'other';
  is_link: boolean;
  size: number;
  mtime: number;
}

export interface RemoteListing {
  path: string;
  home: string;
  entries: RemoteEntry[];
}

export interface LocalListing extends RemoteListing {
  downloads: string;
}

export interface TransferItemInfo {
  name: string;
  size: number;
  transferred: number;
  status: 'pending' | 'running' | 'done' | 'failed' | 'canceled';
  error: string;
}

export interface TransferJobInfo {
  id: string;
  session_id: string;
  direction: 'upload' | 'download';
  status: 'queued' | 'running' | 'done' | 'partial' | 'failed' | 'canceled';
  error: string;
  items: TransferItemInfo[];
  total_bytes: number;
  transferred_bytes: number;
  remote_dir: string;
  local_dir: string;
  created_at: number;
  updated_at: number;
}

export interface KeyConfigBindEntry {
  host_name: string;
  alias: string;
  action: 'added' | 'updated' | 'unchanged';
}

export interface KeyConfigBindInfo {
  path: string;
  updated: boolean;
  entries: KeyConfigBindEntry[];
  warnings: string[];
}

export interface DeployKeyResult {
  host_id: number;
  key_id: number;
  key_name: string;
  key_fingerprint: string;
  path: string;
  changed: boolean;
  already_present: boolean;
  bound: boolean;
}

export interface StagedUpload {
  upload_id: string;
  name: string;
  size: number;
}

export interface PortForwardRuntime {
  id?: number;
  running: boolean;
  local_port?: number;
  remote_host?: string;
  remote_port?: number;
  active_connections: number;
  total_connections: number;
  last_error: string;
  started_at: number | null;
}

export interface PortForwardInfo {
  id: number;
  name: string;
  via_host_id: number;
  via_host_name: string;
  local_port: number;
  remote_host: string;
  remote_port: number;
  created_at: number;
  updated_at: number;
  runtime: PortForwardRuntime;
}

export interface PortForwardPayload {
  name: string;
  via_host_id: number;
  local_port: number;
  remote_host: string;
  remote_port: number;
}

export interface KubeScanCandidate {
  filename: string;
  path: string;
  size: number;
  mtime: number;
  sha256: string;
  valid: boolean;
  reason: string;
  current_context: string;
  clusters: number;
  contexts: number;
  users: number;
  servers: string[];
  imported: boolean;
  update_available: boolean;
  config_id: number | null;
  config_name: string;
}

export interface KubeScanResult {
  kube_dir: string;
  exists: boolean;
  candidates: KubeScanCandidate[];
}

export interface KubeContextSummary {
  name: string;
  cluster: string;
  server: string;
  current: boolean;
}

export type KubeJsonValue = null | boolean | number | string | KubeJsonValue[] | { [key: string]: KubeJsonValue };
export type KubeConfigObject = { [key: string]: KubeJsonValue };

export interface KubeConfigDetail extends KubeConfigInfo {
  available_contexts: KubeContextSummary[];
  format: 'yaml' | 'json';
  kubeconfig: KubeConfigObject;
}

export interface KubeConfigInfo {
  id: number;
  name: string;
  filename: string;
  sha256: string;
  size: number;
  current_context: string;
  clusters: number;
  contexts: number;
  users: number;
  server: string;
  jump_host_id: number | null;
  jump_host: { id: number; name: string } | null;
  created_at: number;
  updated_at: number;
}

export interface KubeImportResult {
  imported: KubeConfigInfo[];
  updated: KubeConfigInfo[];
  skipped: { filename: string; code: string; message: string }[];
}

export interface KubeExportResult {
  config: KubeConfigInfo;
  path: string;
  filename: string;
  unchanged: boolean;
}

export type McpScope = 'ssh' | 'kubernetes';
export type McpToolName = 'list_hosts' | 'ssh_exec' | 'list_kube_configs' | 'kubectl';

export interface McpCommand {
  tool: McpToolName;
  host_id?: number;
  host_name?: string;
  command?: string;
  sudo?: boolean;
  config_id?: number;
  config_name?: string;
  config_filename?: string;
  args?: string[];
}

export interface McpRiskReason {
  severity: 'high' | 'medium' | 'low';
  code: string;
  title: string;
  detail: string;
  command_index?: number;
}

export interface McpRiskAssessment {
  level: 'high' | 'medium' | 'low';
  summary: string;
  high_count: number;
  medium_count: number;
  reasons: McpRiskReason[];
}

export interface AiReviewAssessment {
  status?: 'ok' | 'skipped' | 'error' | string;
  configured?: boolean;
  enabled?: boolean;
  security_review_enabled?: boolean;
  verdict: 'allow' | 'warn' | 'block' | 'skipped' | string;
  risk_level?: 'low' | 'medium' | 'high' | 'unknown' | string;
  summary?: string;
  reasons?: string[];
  model?: string;
  latency_ms?: number;
  error_code?: string;
}

export interface AiConfig {
  enabled: boolean;
  configured: boolean;
  base_url: string;
  model: string;
  temperature: number;
  timeout_seconds: number;
  security_review_enabled: boolean;
  has_api_key: boolean;
}

export interface AiTestResult {
  ok: boolean;
  reply: string;
  model: string;
  latency_ms: number;
}

export interface AiToolEvent {
  name: string;
  command?: string;
  ok: boolean;
  blocked?: boolean;
  exit_code?: number | null;
  timed_out?: boolean;
  truncated?: boolean;
  error_code?: string;
  error?: string;
  output?: string;
}

export interface AiChatReply {
  reply: string;
  model: string;
  latency_ms: number;
  context_included: boolean;
  tool_events?: AiToolEvent[];
}

export interface McpAuthRequest {
  id: string;
  client_name: string;
  client_version: string;
  scopes: McpScope[];
  commands: McpCommand[];
  duration_seconds: number;
  message: string;
  created_at: number;
  expires_at: number;
  status: 'pending' | 'approved' | 'denied' | 'expired';
  auto_approved?: boolean;
  risk?: McpRiskAssessment;
  ai_review?: AiReviewAssessment | null;
}

export interface McpGrant {
  id: string;
  token: string;
  client_name: string;
  client_version: string;
  scopes: McpScope[];
  commands: McpCommand[];
  duration_seconds: number;
  created_at: number;
  expires_at: number;
  last_used_at: number | null;
  request_id: string;
  auto_approved?: boolean;
  risk?: McpRiskAssessment;
  ai_review?: AiReviewAssessment | null;
}

export interface McpAutoRule {
  id: string;
  client_name: string;
  client_version: string;
  allow_low_risk?: boolean;
  allow_high_risk?: boolean;
  created_at: number;
  expires_at: number;
}

export interface McpGrantList {
  grants: McpGrant[];
  now: number;
}

export interface McpInfo {
  port: number;
  protocol: string;
  endpoint: string;
  auth_request_url: string;
  auth_status_url: string;
  pending_requests: number;
  active_grants: number;
  scopes: { id: McpScope; label: string }[];
}

export interface PodContainerInfo {
  name: string;
  image: string;
  ready: boolean;
  restarts: number;
  state: string;
  state_reason: string;
}

export interface PodInfo {
  namespace: string;
  name: string;
  phase: string;
  reason: string;
  message: string;
  ready: string;
  ready_count: number;
  total_count: number;
  restarts: number;
  node_name: string;
  pod_ip: string;
  host_ip: string;
  start_time: string;
  deletion_timestamp: string | null;
  containers: PodContainerInfo[];
}

export interface KubePodsResult {
  cluster: KubeConfigInfo;
  pods: PodInfo[];
  count: number;
  fetched_at: number;
  duration_ms: number;
  used_jump: boolean;
  truncated: boolean;
}

export interface PodConnectResult {
  ok: boolean;
  cluster_id: number;
  cluster_name: string;
  namespace: string;
  pod: string;
  container: string;
  command: string;
  terminal: string;
  method: 'terminal' | 'print';
  warnings: string[];
}

export interface PodSessionInfo {
  id: string;
  cluster_id: number;
  cluster_name: string;
  namespace: string;
  pod: string;
  container: string;
  status: 'connected' | 'closed' | 'error';
  exit_code: number;
  error: string;
  created_at: number;
  cols: number;
  rows: number;
}
