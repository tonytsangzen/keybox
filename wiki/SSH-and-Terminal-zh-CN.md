[English](SSH-and-Terminal) | **简体中文**

# SSH 与终端

完整细节见 `docs/zh-CN/ssh.md`、`docs/zh-CN/development.md`、`docs/zh-CN/limitations.md`。

## 从 `~/.ssh` 导入

- 解析 `~/.ssh/config`（`Host`、`HostName`、`User`、`Port`、`IdentityFile`、支持通配符的 `Include`、令牌展开）与 `known_hosts` 中的明文主机名。
- 按指纹绑定保险库已有密钥；可勾选一并导入引用的私钥。SSH 目录之外的密钥文件不会被读取。
- 跳过重复条目与通配符 Host；整个过程只读。

## 内建 SSH 客户端

- 标签页终端（libssh2 + xterm.js），支持多会话并行与 SSE 流式传输。
- 使用保险库绑定的密钥（含口令加密密钥）或主机登录密码，支持密码与 keyboard-interactive 回退。
- 主机密钥通过 Keybox 内置 SQLite `known_hosts` 表校验（不读写 `~/.ssh/known_hosts`）；未知或不匹配时挂起连接并弹出全局确认框；主机可开启 `ignore_known_hosts` 跳过校验。
- 跳板机：基于 `direct-tcpip` 的逐级隧道，每一跳独立校验主机密钥并认证；最多 8 级，自动阻止循环。
- 通过 `connect_id` 可取消正在建立的连接；最近探测失败的主机禁止连接（`host_unreachable`）。
- 全屏模式自动隐藏标签栏（鼠标移至顶部 8px 边缘或点击顶部把手展开）。
- 历史连接列表仅记录手工会话；Ping 探测不更新最近连接时间。

## 文件传输

- SFTP 目录浏览、新建远程文件夹、本机目录面板（路径栏可直接输入跳转）。
- SCP 批量上传 / 下载文件与递归目录树，逐任务进度与字节数。
- 支持从系统拖入远程区 / 终端上传，以及在本地与远程面板间拖动。
- 上传校验相对路径、展开本地目录时跳过符号链接、以 `O_NOFOLLOW` 打开文件；下载拒绝符号链接目标。
- 浏览器拖入文件暂存到 `<数据目录>/tmp/uploads`（`0700`），任务完成后删除。

## 公钥部署

- `POST /api/hosts/:id/deploy-key`（或界面弹窗）：选择或新建密钥，使用登录密码（或主机已保存密码）认证，经 SFTP 将公钥追加到远端 `~/.ssh/authorized_keys`。
- 可选部署后绑定主机与同时导出到本地 `~/.ssh`。
- 按密钥类型 + base64 去重（兼容 `options` 前缀），保留已有内容与权限；新建 `.ssh` `0700`、`authorized_keys` `0600`；原子重命名并带直接写入回退；拒绝符号链接 / 非普通文件。
- 支持经跳板链部署；最近探测失败的主机禁止部署。

## 端口映射

- 仅本地转发（固定 `127.0.0.1`）；每条规则选择主机 / 跳板机、本地端口、目标主机与端口。
- 每个入站连接独立建立经认证的 SSH 会话并通过 `direct-tcpip` 转发。
- 重复本地端口被拒绝；编辑运行中的规则会先停止旧隧道；锁定保险库或删除所用主机时停止隧道。
- 持久映射（`auto_start`）在断线、锁定解锁与应用重启后由后台监督线程自动重试恢复。

## 系统 ssh 接管

- 设置页开关改写 `~/.ssh/config`：受管主机仅保留受管认证指令（`# keybox-managed` 标记），不再包含指向私钥文件的 `IdentityFile`。
- 密钥认证：每台密钥主机一个 Unix socket（`0600`，`/tmp/keybox-<uid>-<hash>`），实现 OpenSSH agent 协议；仅在签名时解密密钥到内存并随即清零，支持 `session-bind@openssh.com`。
- 密码认证：`.keybox/bin/ssh` 包装脚本与 `keybox-askpass` 助手，登录 shell `PATH` 加入受管块；仅对已审批的 Keybox 密码主机回应密码提示。
- 沿用三层安全策略（`ssh_mode`：`allow` / `deny` / `approve`）与终端会话审批弹窗；`ignore_known_hosts` 写入 `StrictHostKeyChecking no` 与 `UserKnownHostsFile /dev/null`。
- 目前仅支持 macOS / Linux 本机直连主机；需 Keybox 运行且保险库已解锁。

## MAC 自动识别与合并

- 内建 SSH 成功认证后尽力读取远端网卡 MAC（依次尝试 `/sys/class/net/*/address`、`ifconfig -a`、`ip link`，约 1 秒超时）。
- 若发现其他主机 MAC 相同，全局弹窗提供「合并主机 / 暂不合并」。
- 合并保留当前连接主机，合并缺失凭据、sudo 密码、分组、跳板角色、Kubernetes 类型、探测状态、最近连通时间与备注，在事务中迁移引用、停止重复主机的端口映射并记录 `host.merge`；「暂不合并」仅本次进程内抑制提示。
