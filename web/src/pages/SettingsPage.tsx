import { Bot, Boxes, FolderOpen, KeyRound, KeySquare, Server, Settings, ShieldCheck, Timer, Upload } from 'lucide-react';

interface Props {
  sshDir: string;
  kubeDir: string;
  keyCount: number;
  hostCount: number;
  onOpenHostImport: () => void;
  onOpenSshImport: () => void;
  onOpenKubeImport: () => void;
  onOpenAutoLock: () => void;
  onOpenMasterPassword: () => void;
  onGoAi: () => void;
}

export function SettingsPage({
  sshDir,
  kubeDir,
  keyCount,
  hostCount,
  onOpenHostImport,
  onOpenSshImport,
  onOpenKubeImport,
  onOpenAutoLock,
  onOpenMasterPassword,
  onGoAi,
}: Props) {
  return (
    <div className="page-stack">
      <div className="page-actions">
        <div className="page-actions-info">
          <strong>设置</strong>
          <span className="page-actions-sub">本机数据导入与安全偏好</span>
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title"><Upload size={17} /> 本机数据导入</h2>
            <div className="card-sub">
              远程主机与 Kubernetes 页面仅在还没有对应数据时直接显示导入引导；已有数据后，本机导入选项集中在这里。
            </div>
          </div>
        </div>
        <div className="card-body settings-import-grid">
          <section className="settings-import-card">
            <div className="settings-import-head">
              <span className="settings-import-icon"><FolderOpen size={18} /></span>
              <div>
                <h3>SSH 本机数据（~/.ssh）</h3>
                <div className="settings-path mono" title={sshDir}>{sshDir}</div>
              </div>
            </div>
            <p>
              扫描本机 SSH 配置或密钥目录，将已有主机与私钥导入保险库。当前已有 {keyCount} 把密钥、{hostCount} 台主机。
            </p>
            <div className="settings-import-actions">
              <button type="button" className="btn btn-primary" onClick={onOpenHostImport}>
                <Server size={15} /> 从 ~/.ssh 导入主机
              </button>
              <button type="button" className="btn btn-secondary" onClick={onOpenSshImport}>
                <KeyRound size={15} /> 导入 ~/.ssh 密钥
              </button>
            </div>
          </section>

          <section className="settings-import-card">
            <div className="settings-import-head">
              <span className="settings-import-icon"><Boxes size={18} /></span>
              <div>
                <h3>Kubernetes 本机数据（~/.kube）</h3>
                <div className="settings-path mono" title={kubeDir}>{kubeDir}</div>
              </div>
            </div>
            <p>
              扫描本机 .kube 目录中的 kubeconfig，导入后每个文件按当前上下文生成一个集群入口卡片，原始文件保持不变。
            </p>
            <div className="settings-import-actions">
              <button type="button" className="btn btn-primary" onClick={onOpenKubeImport}>
                <Upload size={15} /> 从 .kube 导入 kubeconfig
              </button>
            </div>
          </section>
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title"><ShieldCheck size={17} /> 界面与安全</h2>
            <div className="card-sub">自动锁定、主密码与大模型配置入口。</div>
          </div>
        </div>
        <div className="card-body settings-action-list">
          <button type="button" className="settings-action-row" onClick={onOpenAutoLock}>
            <span className="settings-action-icon"><Timer size={17} /></span>
            <span className="settings-action-text">
              <strong>自动锁定主界面</strong>
              <span>设置无操作后自动锁定主界面；已授权的 MCP 调用保持运行。</span>
            </span>
            <span className="settings-action-go">打开</span>
          </button>
          <button type="button" className="settings-action-row" onClick={onOpenMasterPassword}>
            <span className="settings-action-icon"><KeySquare size={17} /></span>
            <span className="settings-action-text">
              <strong>修改主密码</strong>
              <span>重新派生保险库密钥并重新加密全部已保存数据。</span>
            </span>
            <span className="settings-action-go">打开</span>
          </button>
          <button type="button" className="settings-action-row" onClick={onGoAi}>
            <span className="settings-action-icon"><Bot size={17} /></span>
            <span className="settings-action-text">
              <strong>大模型配置</strong>
              <span>配置 OpenAI 兼容模型、安全预审核与终端 AI 助手。</span>
            </span>
            <span className="settings-action-go">打开</span>
          </button>
        </div>
      </div>
    </div>
  );
}
