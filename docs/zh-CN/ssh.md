[English](../ssh.md) | **简体中文**

# SSH 客户端与连接

本文档覆盖 `~/.ssh` 主机导入、内建 SSH 客户端（libssh2 + xterm.js）、系统 ssh 命令接管，
以及连接时主机 MAC 自动识别与相同 MAC 合并。功能清单见 [功能详解](features.md)，端点定义见 [HTTP API](api.md)。

## 从 `~/.ssh` 导入主机

- 入口：`设置` 页「本机数据导入 → 从 ~/.ssh 导入主机」，或远程主机页在尚无主机时通过空状态「从 ~/.ssh 导入」进入。
- `~/.ssh/config`：按 `Host` 块解析具体别名（忽略通配符 `*` / `?` / `!` 与 `Match` 块），读取 `HostName`、`User`、`Port`、`IdentityFile`（可多条），并跟随 `Include`（相对 `~/.ssh` 或绝对路径，支持 `*` / `?` 通配，递归深度上限 4，带循环保护）。支持 `%h`、`%r`、`%p`、`%d`、`%u`、`%%` 令牌展开与 `~` 展开；未写 `User` 时使用当前系统用户名，未写 `Port` 时为 22。
- 密钥关联：对每个 `IdentityFile`，只读取 SSH 目录内的普通文件并计算公钥指纹——若保险库中已有同指纹密钥则直接绑定；若尚未入库且为可识别的私钥，导入主机时可勾选「同时导入 IdentityFile 引用的私钥」将其一并导入并绑定（加密密钥未提供口令时以「口令未验证」状态入库，之后可在密钥详情中验证）；位于 SSH 目录之外的密钥文件不会被读取，主机以未绑定状态导入，可稍后手动绑定。未写 `IdentityFile` 时尝试用 SSH 目录中的 `id_ed25519` / `id_ecdsa` / `id_rsa` 匹配保险库中已有密钥。
- `known_hosts`：解析明文主机名（支持逗号分隔的多主机与 `[host]:port`），跳过哈希主机名（`|1|...`）、通配符条目与 `@cert-authority` / `@revoked` 标记；用户名默认取当前系统用户、不绑定密钥，导入后可编辑完善。已在 `config` 中出现的 `hostname:port` 不会在 `known_hosts` 中重复列出。
- 去重：与已有主机同名，或 `hostname + port + username` 相同的条目会标记为「已登记」并禁止重复导入；通配符 Host 不会被导入。整个过程只读，不会修改 `~/.ssh/config` 或 `known_hosts`。

## 内建 SSH 客户端安全模型

- **凭据来源**：会话与传输任务在创建时向 `Service::host_credentials` 请求当前主机的解密凭据（活跃密钥的 OpenSSH 私钥与已保存口令，或主机登录密码）；私钥、口令与密码仅保存在对应会话 / 任务的进程内存中，使用完毕后用安全擦除清零；不会写回磁盘或出现在日志中。保险库锁定时界面随之卸载并关闭全部内建会话，传输任务取消。
- **主机密钥校验（自建 known_hosts 数据库 + 主动弹窗）**：连接握手后使用 Keybox 内置 SQLite `known_hosts` 表（每个 hostname + port 保存一个受信密钥，不读取也不写入系统 `~/.ssh/known_hosts`）校验服务器主机密钥；匹配才继续认证。未知或不匹配（含 key type 变化）时，后端在发送任何凭据前挂起该连接并登记 `host-key-requests` 确认请求；前端全局弹窗展示目标主机、密钥类型、新指纹与已保存指纹（不匹配时高亮警告），由用户选择信任或拒绝。用户确认后后端写入/更新数据库并让原连接继续完成认证，整个流程对 MCP Agent 透明（Agent 无需处理 `host_key_unknown` 或重试）；拒绝返回 `host_key_denied`，120 秒未确认返回 `host_key_timeout`，锁定界面/保险库会取消待确认请求返回 `host_key_cancelled`。主机配置 `ignore_known_hosts=true` 时完全跳过主机密钥校验。`GET /api/ssh/known-hosts` 只提供只读查询，管理接口不提供直接增删改 known_hosts 的能力；确认只能通过 `GET /api/ssh/host-key-requests` 与 `POST /api/ssh/host-key-requests/:id/approve|deny` 完成。
- **认证方式**：密钥主机使用 `libssh2_userauth_publickey_frommemory` 直接加载内存中的 OpenSSH 格式私钥（支持 Keybox 生成的口令加密格式）；密码主机先尝试密码认证，再尝试 keyboard-interactive 并用保存的密码回应提示。已撤销 / 已过期密钥、缺少凭据或异常跳板关系（循环 / 层级过深 / 跳板机缺少凭据）会被后端拒绝（`credentials_missing` / `jump_invalid`）。
- **跳板链与主机校验**：经跳板机连接时，从最外层跳板到目标依次建立 SSH 会话（`libssh2_channel_direct_tcpip_ex`），每一跳都会单独执行 Keybox known_hosts 数据库主机密钥校验（尊重各主机的 ignore_known_hosts）（未知密钥需显式确认，不匹配以 `host_key_mismatch` 中止）并使用该跳板主机在保险库中的密钥或密码认证；任一跳失败都会关闭已建立的整条隧道并返回对应错误（`connect_failed` / `handshake_failed` / `auth_failed` / `jump_tunnel_failed`）。显式配置的跳板关系损坏返回 `jump_invalid`。最近一次探测失败的目标主机仍禁止新建内建会话与部署（`host_unreachable`）；未探测或探测成功的主机可正常经跳板连接。
- **端口映射安全**：规则只监听本机回环 `127.0.0.1`，不会绑定外部地址；每个入站连接都独立建立经过所选 SSH 主机（及其跳板链）认证的加密会话，再通过 `direct-tcpip` 转发，不缓存或记录转发数据。启动前会实际校验凭据与连接；锁定保险库、关闭程序或删除所用主机时停止对应监听并断开活动连接；规则变更写入活动日志（`port_forward.create/update/delete`），不包含凭据或数据内容。
- **文件传输**：目录浏览与建目录使用独立 SFTP 连接，文件上传 / 下载与目录递归使用 SCP（`libssh2_scp_send64` / `libssh2_scp_recv2`）；每个传输任务使用独立的短生命周期 SSH 连接，因此不会阻塞交互终端。上传会校验相对路径（拒绝 `..`、绝对路径、控制字符），本机目录展开时跳过符号链接，打开文件使用 `O_NOFOLLOW`；下载目标为符号链接时拒绝写入，失败 / 取消时删除未完成的本地文件或尽力清理远端半成品。浏览器拖入的文件先流式暂存到 `<数据目录>/tmp/uploads`（`0700`，单文件受 2GB HTTP 负载上限限制），任务结束后立即删除，残留由定期清理与退出清理兜底。本地 / 远程目录列表接口沿用回环地址 + 访问令牌 + Host 校验，仅能访问当前系统用户有权限的路径。

- **公钥部署**：`POST /api/hosts/:id/deploy-key` 通过 `Service::deploy_key_target` 获取主机、活跃密钥公钥与可选已保存密码，使用密码凭据走同一个 libssh2 连接层（同样执行 Keybox known_hosts 显式信任 / 主机密钥不匹配拒绝，并支持主机 ignore_known_hosts），随后仅通过 SFTP 操作远端 `~/.ssh/authorized_keys`。写入前拒绝 `~/.ssh` 或 `authorized_keys` 为符号链接 / 非普通文件；新目录权限 `0700`、新文件 `0600`，已有文件保留原权限；内容先写入同目录随机临时文件再尝试原子重命名（`posix-rename` / rename 覆盖，均不可用时回退直接写入）；按密钥类型与 base64 数据判断是否已存在，避免重复追加；远端 `authorized_keys` 超过 4MB 时拒绝读取。显式输入的登录密码仅保存在本次请求内存中并在用后安全擦除，不会修改主机已保存的密码；只有 `bind_host=true` 时才会把主机切换为密钥认证（按既有规则清除原保存密码）并写入 `host.update` 审计。弹窗中的「直接新建密钥」通过现有密钥创建接口生成密钥（可自动生成口令，仅在部署结果中完整显示一次并保存到保险库）；「同时导出到用户目录（~/.ssh）」复用现有导出实现（私钥 `0600`、公钥 `0644`、不跟随符号链接、不覆盖同名文件），已存在未修改的导出部署时会自动跳过，导出失败不会影响已经成功的主机部署而在结果中给出警告。

- **SSH config 自动绑定**：仅编辑 SSH 目录下的主配置文件 `config`，不修改 `Include` 引入的文件；解析并匹配明文 `Host` 块（跳过 `Match` 与通配符块作为目标），保留用户其余内容与模式，不改变注释、缩进或其他 Host 选项。写入前检查目标为普通文件且非符号链接（符号链接/目录/超大文件直接跳过并返回警告）；保留原文件权限，新建为 `0600`；使用 `O_NOFOLLOW` 原子写入并在写失败时回滚结果（不报告已绑定）。写入值会转义 `%` 并在包含空白或引号时加双引号；只处理当前在 Keybox 中绑定到该密钥（`hosts.key_id`）的主机。

## 系统 ssh 命令接管

- **启用与配置**：设置页「系统 ssh 接管」开关（`GET /api/ssh-takeover/status`、`POST /api/ssh-takeover/enable|disable`）。启用时清理 Keybox 已导出的私钥文件（含 `.pub`）与部署记录，并改写 `~/.ssh/config`：受管主机的 Host 块只保留 `HostName` / `User` / `Port` 与 Keybox 写入的认证路由指令，不再包含指向私钥文件的 `IdentityFile`。密钥认证主机写入 `IdentityAgent <Keybox socket>`、`IdentityFile none`、`PubkeyAuthentication yes`、`PreferredAuthentications publickey`（`IdentityFile none` 仅用于禁用用户默认身份文件，不指向任何文件）；密码认证主机写入 `IdentityAgent none`、`PubkeyAuthentication no`、`PreferredAuthentications password,keyboard-interactive`。写入的指令均带 `# keybox-managed` 标记，停用时整段移除。
- **密钥认证**：Keybox 在短路径临时目录（`/tmp/keybox-<uid>-<data_dir 哈希>`）为每台密钥主机监听独立 Unix socket（`0600`，目录 `0700`），实现 OpenSSH agent 协议。ssh 发起签名请求时，Keybox 才从保险库解密主机绑定密钥到内存中完成签名，随即安全擦除；私钥明文不离开 Keybox 进程，也不写入磁盘临时文件。支持 `session-bind@openssh.com` 扩展。
- **密码认证**：启用时在 `~/.ssh` 所在用户目录（默认即 `$HOME`）的 `.keybox/bin` 写入 `ssh` 包装脚本与 `keybox-askpass` 助手，并在登录 shell 配置（zsh 为 `.zshrc`，bash 为 `.bashrc` / `.bash_profile`）追加受管 PATH 块；新开终端后生效。包装脚本仅在目标为 Keybox 密码认证主机时设置 `SSH_ASKPASS` 与 `SSH_ASKPASS_REQUIRE=force`，避免影响其他 ssh 调用；askpass 助手经本地 Unix socket 请求密码，Keybox 按需解密并仅返回给通过审批的请求，随后清理解密缓冲。非密码/口令提示（如验证码、私钥口令）会被拒绝。
- **终端会话审批与安全级别**：系统 ssh 接管沿用三层安全策略（全局 → 主机分组 → 设备）的 `ssh_mode`：`allow`（允许，直接使用保险库凭据、不弹窗）、`deny`（禁止，直接拒绝签名与密码获取并返回 `policy_denied`）、`approve`（审批，默认值）。审批模式下，某台主机在某个终端会话内首次请求时，Keybox 前端弹窗展示目标主机、认证方式、密钥指纹、请求动作与终端会话信息；允许后该主机在此终端会话内自动放行（密钥认证与密码认证共用授权），拒绝或 120 秒未确认则认证失败。主界面锁定时暂停新的审批请求（允许/禁止策略仍立即生效），保险库锁定时拒绝全部请求并清空会话授权。每次审批、签名、密码获取与策略拒绝都写入审计日志（不含密钥、密码或导出路径）。
- **known_hosts 忽略配置**：主机的 `ignore_known_hosts` 开启后，Keybox 内置 SSH 跳过主机密钥校验；系统 ssh 接管会为该主机写入 `StrictHostKeyChecking no` 与 `UserKnownHostsFile /dev/null` 受管指令（关闭后移除）。
- **安全边界**：Unix socket 仅本机同用户可访问（校验对端 UID 与连接进程的终端会话），但同用户进程仍可能发起请求，因此首次使用必须经用户在 Keybox 界面确认；Keybox 未运行或保险库未解锁时系统 ssh 无法取得凭据。密钥与密码只在 Keybox 进程内存中短暂解密使用后清零。

## 主机 MAC 自动识别与相同 MAC 合并

- **连接时自动分析（无需手工输入）**：主机表单不再要求填写 MAC 地址。使用内建 SSH 客户端连接主机（`POST /api/ssh/sessions`）时，在认证成功后会尽力通过远程命令读取目标机网卡 MAC（依次尝试 `/sys/class/net/*/address`、`ifconfig -a`、`ip link`，超时约 1 秒，失败不影响会话），取第一个非全零 / 非广播 MAC 规范化（`aa:bb:cc:dd:ee:ff`）后写入主机的 `mac_address` 字段；新增主机与已有主机都在首次连接时自动分析。查询命令执行失败、无输出或目标为无标准网络工具的系统时不产生提示。
- **提示合并请求**：记录 MAC 后与该主机的其他同 MAC 主机比较，若发现重复则生成一条内存中的合并请求（`GET /api/hosts/merge-requests`）；前端全局弹窗（任意页面）展示「当前连接的主机（合并后保留）」与「相同 MAC 的已有主机（合并后移除）」及 MAC 地址，提供「合并主机 / 暂不合并」。同一组主机只保留一条请求；连接另一台已有同 MAC 的主机也会触发同样的提示。
- **合并动作**：`POST /api/hosts/merge-requests/:id/approve` 保留当前连接的主机，把重复主机的缺失登录凭据（密钥 / 密码）、sudo 密码、分组、跳板机角色、Kubernetes 类型、探测状态、最近连通时间与备注合并过来（备注中追加「自动合并主机「…」」记录），并迁移所有引用：依赖被合并主机的 `hosts.jump_host_id`、`port_forwards.via_host_id`、`kube_configs.jump_host_id` 全部指向保留主机，随后删除重复主机记录并记录 `host.merge` 审计（只含主机名、地址与 MAC，不含任何密码 / 密钥 / kubeconfig 内容）。合并操作在数据库事务中完成；API 还会停止被合并主机的端口转发运行时。
- **暂不合并**：`POST /api/hosts/merge-requests/:id/dismiss`（或弹窗关闭 / Esc）保留两台主机记录，并在本次进程运行期间不再就同一组（连接主机 + MAC + 重复主机列表）提示；该抑制状态仅存内存，重启后重新评估。锁定保险库会清空待处理合并请求与抑制记录；删除主机时同步移除相关请求。
- **非自动合并**：仅在创建 / 更新主机时通过接口显式提供相同 `mac_address` 不会静默合并（界面不提供该输入），必须经过连接分析后的合并请求由用户确认；`mac_address` 在主机 JSON 中作为元数据返回，不参与任何认证或凭据校验。
