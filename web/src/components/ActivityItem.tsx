import {
  Activity,
  Bot,
  Ban,
  Boxes,
  Download,
  Eye,
  FolderOpen,
  KeyRound,
  Lock,
  LockOpen,
  Pencil,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Timer,
  Trash2,
  Upload,
  Waypoints,
  type LucideIcon,
} from 'lucide-react';
import { cx } from './ui';

export type ActivityTone = 'brass' | 'moss' | 'steel' | 'warn' | 'danger' | 'muted';
export type ActivityCategory = 'key' | 'host' | 'vault' | 'other';

interface ActionMeta {
  label: string;
  tone: ActivityTone;
  icon: LucideIcon;
  category: ActivityCategory;
}

const KNOWN: Record<string, ActionMeta> = {
  'vault.setup': { label: '初始化保险库', tone: 'moss', icon: ShieldCheck, category: 'vault' },
  'vault.unlock': { label: '解锁保险库', tone: 'steel', icon: LockOpen, category: 'vault' },
  'vault.lock': { label: '锁定保险库', tone: 'muted', icon: Lock, category: 'vault' },
  'vault.change_password': { label: '更换主密码', tone: 'brass', icon: ShieldCheck, category: 'vault' },
  'ui.lock': { label: '锁定主界面', tone: 'muted', icon: Lock, category: 'vault' },
  'ui.unlock': { label: '解锁主界面', tone: 'moss', icon: LockOpen, category: 'vault' },
  'ui.settings': { label: '自动锁定设置', tone: 'steel', icon: Timer, category: 'vault' },
  'settings.network_update': { label: '更新网络与全局跳板机', tone: 'steel', icon: Waypoints, category: 'other' },
  'ai.config_update': { label: '更新大模型配置', tone: 'steel', icon: Bot, category: 'other' },
  'password.create': { label: '新增账号密码', tone: 'brass', icon: Lock, category: 'vault' },
  'password.update': { label: '更新账号密码', tone: 'steel', icon: Pencil, category: 'vault' },
  'password.delete': { label: '删除账号密码', tone: 'danger', icon: Trash2, category: 'vault' },
  'password.revealed': { label: '查看账号密码', tone: 'warn', icon: Eye, category: 'vault' },
  'password_group.create': { label: '新建密码箱分组', tone: 'brass', icon: FolderOpen, category: 'vault' },
  'password_group.rename': { label: '重命名密码箱分组', tone: 'steel', icon: Pencil, category: 'vault' },
  'password_group.delete': { label: '删除密码箱分组', tone: 'danger', icon: Trash2, category: 'vault' },
  'password_group.assign': { label: '移动账号到分组', tone: 'steel', icon: FolderOpen, category: 'vault' },
  'key.create': { label: '创建密钥', tone: 'brass', icon: KeyRound, category: 'key' },
  'key.import': { label: '导入密钥', tone: 'steel', icon: Upload, category: 'key' },
  'key.export': { label: '导出到 ~/.ssh', tone: 'moss', icon: Download, category: 'key' },
  'key.undeploy': { label: '移除部署文件', tone: 'muted', icon: Trash2, category: 'key' },
  'key.rotate': { label: '轮换密钥', tone: 'moss', icon: RefreshCw, category: 'key' },
  'key.revoke': { label: '撤销密钥', tone: 'danger', icon: Ban, category: 'key' },
  'key.delete': { label: '删除密钥', tone: 'danger', icon: Trash2, category: 'key' },
  'key.expire': { label: '密钥到期', tone: 'warn', icon: Timer, category: 'key' },
  'key.passphrase_changed': { label: '更换密钥口令', tone: 'brass', icon: KeyRound, category: 'key' },
  'key.passphrase_saved': { label: '保存密钥口令', tone: 'moss', icon: ShieldCheck, category: 'key' },
  'key.passphrase_cleared': { label: '清除密钥口令', tone: 'warn', icon: ShieldAlert, category: 'key' },
  'key.passphrase_revealed': { label: '查看密钥口令', tone: 'warn', icon: Eye, category: 'key' },
  'key.update': { label: '更新密钥信息', tone: 'steel', icon: Pencil, category: 'key' },
  'key.config_bind': { label: '更新 SSH 配置绑定', tone: 'steel', icon: Pencil, category: 'key' },
  'kube_config.import': { label: '导入 kubeconfig', tone: 'brass', icon: Upload, category: 'other' },
  'kube_config.update': { label: '更新 kubeconfig', tone: 'steel', icon: RefreshCw, category: 'other' },
  'kube_config.export': { label: '导出 kubeconfig 到 .kube', tone: 'moss', icon: Download, category: 'other' },
  'kube_config.delete': { label: '删除 kubeconfig', tone: 'danger', icon: Trash2, category: 'other' },
  'kube_config.jump': { label: '配置集群跳板机', tone: 'brass', icon: Waypoints, category: 'other' },
  'kube_config.pod_connect': { label: '连接 Pod 终端', tone: 'moss', icon: Terminal, category: 'other' },
  'host.create': { label: '添加远程主机', tone: 'brass', icon: Server, category: 'host' },
  'host.update': { label: '更新远程主机', tone: 'steel', icon: Server, category: 'host' },
  'host.delete': { label: '删除远程主机', tone: 'danger', icon: Trash2, category: 'host' },
  'host.merge': { label: '自动合并相同 MAC 主机', tone: 'brass', icon: RefreshCw, category: 'host' },
  'host.password_revealed': { label: '查看主机密码', tone: 'warn', icon: Eye, category: 'host' },
  'host.import': { label: '导入远程主机', tone: 'steel', icon: Upload, category: 'host' },
  'host.connect': { label: '打开 SSH 连接', tone: 'moss', icon: Terminal, category: 'host' },
  'host.deploy_key': { label: '部署公钥到主机', tone: 'moss', icon: Upload, category: 'host' },
  'port_forward.create': { label: '新建端口映射', tone: 'brass', icon: Waypoints, category: 'host' },
  'port_forward.update': { label: '更新端口映射', tone: 'steel', icon: Waypoints, category: 'host' },
  'port_forward.delete': { label: '删除端口映射', tone: 'danger', icon: Trash2, category: 'host' },
  'ssh.connect': { label: '内建 SSH 会话', tone: 'moss', icon: Terminal, category: 'host' },
  'ssh.upload': { label: 'SCP 上传', tone: 'brass', icon: Upload, category: 'host' },
  'ssh.download': { label: 'SCP 下载', tone: 'steel', icon: Download, category: 'host' },
  'host_group.create': { label: '新建主机分组', tone: 'brass', icon: FolderOpen, category: 'host' },
  'host_group.rename': { label: '重命名主机分组', tone: 'steel', icon: Pencil, category: 'host' },
  'host_group.delete': { label: '删除主机分组', tone: 'danger', icon: Trash2, category: 'host' },
  'host_group.assign': { label: '调整主机分组', tone: 'steel', icon: FolderOpen, category: 'host' },
  'host_group.jump': { label: '设置分组跳板机', tone: 'steel', icon: Waypoints, category: 'host' },
  'mcp.authorize': { label: '授权 MCP 客户端', tone: 'moss', icon: ShieldCheck, category: 'other' },
  'mcp.deny': { label: '拒绝 MCP 授权请求', tone: 'warn', icon: ShieldAlert, category: 'other' },
  'mcp.revoke': { label: '撤销 MCP 授权', tone: 'muted', icon: Ban, category: 'other' },
  'mcp.extend': { label: '延长 MCP 授权时效', tone: 'steel', icon: Timer, category: 'other' },
  'mcp.ssh_exec': { label: 'MCP 执行 SSH 命令', tone: 'moss', icon: Terminal, category: 'host' },
  'mcp.scp_upload': { label: 'MCP SCP 上传', tone: 'brass', icon: Upload, category: 'host' },
  'mcp.scp_download': { label: 'MCP SCP 下载', tone: 'steel', icon: Download, category: 'host' },
  'mcp.policy_allow': { label: '安全策略自动允许 MCP', tone: 'brass', icon: ShieldCheck, category: 'other' },
  'mcp.policy_deny': { label: '安全策略拒绝 MCP', tone: 'warn', icon: ShieldAlert, category: 'other' },
  'mcp.kubectl': { label: 'MCP 执行 kubectl', tone: 'steel', icon: Boxes, category: 'other' },
  'mcp.auto_approve': { label: '自动授权 MCP 客户端', tone: 'brass', icon: ShieldCheck, category: 'other' },
  'mcp.auto_rule': { label: '开启指纹自动授权', tone: 'brass', icon: ShieldCheck, category: 'other' },
  'mcp.auto_rule_revoke': { label: '撤销自动授权规则', tone: 'warn', icon: Ban, category: 'other' },
  'mcp.auto_rule_extend': { label: '延长自动授权时效', tone: 'steel', icon: Timer, category: 'other' },
  'mcp.port_forward': { label: 'MCP 建立持久端口映射', tone: 'moss', icon: Waypoints, category: 'host' },
  'mcp.port_forward_delete': { label: 'MCP 删除持久端口映射', tone: 'danger', icon: Trash2, category: 'host' },
};

export function actionMeta(action: string): ActionMeta {
  if (KNOWN[action]) return KNOWN[action];
  const category: ActivityCategory = action.startsWith('key.')
    ? 'key'
    : action.startsWith('host.')
      ? 'host'
      : action.startsWith('vault.')
        ? 'vault'
        : 'other';
  return { label: action, tone: 'muted', icon: Activity, category };
}

export function ActivityIcon({ action, size = 'md' }: { action: string; size?: 'sm' | 'md' }) {
  const meta = actionMeta(action);
  const Icon = meta.icon;
  return (
    <span className={cx('activity-icon', `tone-${meta.tone}`, size === 'sm' && 'activity-icon-sm')}>
      <Icon size={size === 'sm' ? 14 : 16} />
    </span>
  );
}
