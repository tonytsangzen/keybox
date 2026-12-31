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
  mcp_pending_requests?: number;
  ssh_takeover_enabled?: boolean;
  ssh_takeover_pending_requests?: number;
  auto_lock_seconds: number;
  host_probe_interval_seconds: number;
  host_probe_enabled?: boolean;
  biometric_available: boolean;
  biometric_vault_enabled: boolean;
  ssh_dir: string;
  kube_dir: string;
  data_dir: string;
  now: number;
  counts: Counts;
}


export interface SshTakeoverStatus {
  enabled: boolean;
  runtime_dir: string;
  socket_dir: string;
  askpass_socket: string;
  home_dir: string;
  bin_dir: string;
  shim_path: string;
  askpass_path: string;
  state_path: string;
  shell_integration_installed: boolean;
  pending_requests: number;
  now: number;
}

export interface SshTakeoverRequest {
  id: string;
  host_id: number;
  host_name: string;
  hostname: string;
  port: number;
  username: string;
  auth_type: 'key' | 'password';
  auth_label: string;
  key_name: string;
  key_fingerprint: string;
  action: string;
  session_label: string;
  process_name: string;
  peer_pid: number;
  created_at: number;
  expires_at: number;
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


export interface HostKeyRequest {
  id: string;
  host_id: number;
  host_name: string;
  username: string;
  hostname: string;
  port: number;
  key_type: string;
  fingerprint: string;
  stored_fingerprint?: string;
  mismatch: boolean;
  created_at: number;
  expires_at: number;
}

export interface HostGroup {
  id: number;
  name: string;
  created_at: number;
  host_count: number;
}

export type SecurityPolicyMode = 'allow' | 'deny' | 'approve';

export interface SecurityPolicyModes {
  none: SecurityPolicyMode;
  low: SecurityPolicyMode;
  high: SecurityPolicyMode;
}

export interface SecurityPolicyOverrides {
  none: SecurityPolicyMode | null;
  low: SecurityPolicyMode | null;
  high: SecurityPolicyMode | null;
}

export interface SecurityPolicyGroup {
  id: number;
  name: string;
  host_count: number;
  overrides: SecurityPolicyOverrides;
  effective: SecurityPolicyModes;
  ssh_override: SecurityPolicyMode | null;
  ssh_effective: SecurityPolicyMode;
}

export interface SecurityPolicyDevice {
  id: number;
  name: string;
  group_id: number | null;
  group_name: string | null;
  overrides: SecurityPolicyOverrides;
  effective: SecurityPolicyModes;
  ssh_override: SecurityPolicyMode | null;
  ssh_effective: SecurityPolicyMode;
}

export interface SecurityPolicies {
  global: SecurityPolicyModes;
  ssh_global: SecurityPolicyMode;
  groups: SecurityPolicyGroup[];
  devices: SecurityPolicyDevice[];
}

export type HostKind = 'standard' | 'kubernetes';

export interface HostAddressProbe {
  status: 'unknown' | 'ok' | 'failed';
  at: number | null;
  latency_ms: number | null;
  error: string;
  banner: string;
  via_proxy?: boolean;
}

export type ProxyProtocol = 'http' | 'socks5' | 'socks4' | 'socks4a';

export interface ProxyInfo {
  id: number;
  name: string;
  type: ProxyProtocol;
  host: string;
  port: number;
  username: string;
  has_password: boolean;
  created_at: number;
  updated_at: number;
}

export interface ProxyPayload {
  name: string;
  type: ProxyProtocol;
  host: string;
  port: number;
  username?: string;
  password?: string;
}

export interface HostAddressInfo {
  address: string;
  port?: number;
  primary: boolean;
  probe: HostAddressProbe;
  jump_host_id?: number | null;
  jump_host?: { id: number; name: string } | null;
  jump_source?: 'address' | 'host' | 'global' | 'direct' | 'proxy';
  proxy_id?: number | null;
  proxy?: ProxyInfo | null;
  route_mode?: 'jump' | 'proxy' | 'direct';
}

export interface LocalNetworkInfo {
  interface: string;
  address: string;
  netmask: string;
  cidr: string;
}

export interface HostProbeSettings {
  enabled: boolean;
  active: boolean;
  disabled_by_cli: boolean;
  interval_seconds: number;
  single_threaded: boolean;
}

export interface NetworkSettings {
  global_jump_host_id: number | null;
  global_jump_host: { id: number; name: string; hostname: string; port: number; username: string; is_jump: boolean } | null;
  skip_proxy_for_local_network: boolean;
  use_system_proxy: boolean;
  system_proxy: {
    enabled: boolean;
    detected: boolean;
    type: string;
    host: string;
    port: number;
  };
  local_networks: LocalNetworkInfo[];
  local_addresses: string[];
  now: number;
}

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
  ignore_known_hosts: boolean;
  jump_host_id: number | null;
  jump_host: { id: number; name: string } | null;
  jump_chain: JumpChainHop[];
  jump_spec: string | null;
  uses_jump: boolean;
  global_jump_host_id?: number | null;
  uses_global_jump?: boolean;
  global_jump_skipped?: boolean;
  jump_error: string | null;
  jump_dependent_count: number;
  extra_ips: string[];
  address_jumps?: Record<string, number | null>;
  address_proxies?: Record<string, number>;
  address_ports?: Record<string, number>;
  proxy_id?: number | null;
  proxy?: ProxyInfo | null;
  uses_proxy?: boolean;
  addresses: HostAddressInfo[];
  probe: {
    status: 'unknown' | 'ok' | 'failed';
    at: number | null;
    latency_ms: number | null;
    error: string;
    banner: string;
    via_proxy?: boolean;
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

export interface TestAddressResult {
  address: string;
  ok: boolean;
  latency_ms: number;
  banner: string;
  error: string;
  via_proxy?: boolean;
}

export interface TestResult {
  ok: boolean;
  address: string;
  latency_ms: number;
  banner: string;
  error: string;
  via_proxy?: boolean;
  addresses: TestAddressResult[];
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

export interface PasswordGroup {
  id: number;
  name: string;
  created_at: number;
  entry_count: number;
}

export type PasswordAuthPolicy = 'deny' | 'approve' | 'allow';

export interface PasswordEntry {
  id: number;
  name: string;
  account: string;
  url: string;
  category: string;
  group_id: number | null;
  group: { id: number; name: string } | null;
  notes: string;
  auth_policy: PasswordAuthPolicy;
  has_password: boolean;
  created_at: number;
  updated_at: number;
  mcp_access?: {
    request_count: number;
    last_requested_at: number | null;
    retrieved_count: number;
    last_retrieved_at: number | null;
  };
}

export interface PasswordEntryPayload {
  name: string;
  account?: string;
  password?: string;
  url?: string;
  category?: string;
  group_id?: number | null;
  notes?: string;
  auth_policy?: PasswordAuthPolicy;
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

export type Page = 'dashboard' | 'keys' | 'hosts' | 'passwords' | 'proxies' | 'kubernetes' | 'forwards' | 'terminal' | 'mcp' | 'audit' | 'settings';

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
  persistent?: boolean;
  local_port?: number;
  remote_host?: string;
  remote_port?: number;
  active_connections: number;
  total_connections: number;
  reconnect_count?: number;
  last_recovered_at?: number | null;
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
  auto_start: boolean;
  runtime: PortForwardRuntime;
}

export interface PortForwardPayload {
  name: string;
  via_host_id: number;
  local_port: number;
  remote_host: string;
  remote_port: number;
  auto_start?: boolean;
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

export type McpScope = 'ssh' | 'kubernetes' | 'password';
export type McpToolName =
  | 'list_hosts'
  | 'ssh_exec'
  | 'scp_upload'
  | 'scp_download'
  | 'list_kube_configs'
  | 'kubectl'
  | 'port_forward'
  | 'port_forward_delete'
  | 'get_password';

export interface McpCommand {
  tool: McpToolName;
  id?: number;
  host_id?: number;
  host_name?: string;
  command?: string;
  sudo?: boolean;
  config_id?: number;
  config_name?: string;
  config_filename?: string;
  args?: string[];
  via_host_id?: number;
  via_host_name?: string;
  local_port?: number;
  remote_host?: string;
  remote_port?: number;
  local_path?: string;
  remote_path?: string;
  name?: string;
  account?: string;
  auto_start?: boolean;
}

export interface McpRiskReason {
  severity: 'high' | 'low';
  code: string;
  title: string;
  detail: string;
  command_index?: number;
}

export interface McpRiskAssessment {
  level: 'high' | 'low' | 'none';
  summary: string;
  high_count: number;
  low_count: number;
  reasons: McpRiskReason[];
}

export interface AiReviewAssessment {
  status?: 'ok' | 'skipped' | 'error' | string;
  configured?: boolean;
  enabled?: boolean;
  security_review_enabled?: boolean;
  verdict: 'allow' | 'warn' | 'block' | 'skipped' | string;
  risk_level?: 'none' | 'low' | 'high' | 'unknown' | string;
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

export interface AiToolApproval {
  pending: {
    id: string;
    command: string;
    created_at: number;
    expires_at: number;
  } | null;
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
  device_scope?: string[];
  commands?: McpCommand[];
  created_at: number;
  expires_at: number;
}

export interface McpGrantList {
  grants: McpGrant[];
  now: number;
}

export interface McpAgentInfo {
  id: string;
  name: string;
  config_path: string;
  format: 'json' | 'toml' | 'manual' | string;
  injectable: boolean;
  detected: boolean;
  configured: boolean;
  description: string;
  status_error?: string;
}

export interface McpAgentList {
  endpoint: string;
  agents: McpAgentInfo[];
}

export interface McpAgentInjectResult {
  id: string;
  name: string;
  ok: boolean;
  changed?: boolean;
  config_path: string;
  message?: string;
}

export interface McpAgentInjectResponse {
  results: McpAgentInjectResult[];
  injected: number;
  total: number;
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
