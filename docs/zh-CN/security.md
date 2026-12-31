[English](../security.md) | **简体中文**

# 安全模型

本文档说明 Keybox 的数据存储、加密、锁定与接口防护模型。与具体功能相关的安全约束分布在
[SSH 客户端与连接](ssh.md)、[MCP 接口](mcp.md)、[Kubernetes 与 kubeconfig](kubernetes.md) 文档中；
已知限制与边界见 [已知限制](limitations.md)。

## 安全边界概述

- Keybox 的核心目标是限制大模型 / 外部 Agent 获取密码、私钥与 kubeconfig 凭据：凭据仅在进程内存中进入受控连接，Agent 通过 MCP 只能请求执行明确列出的命令。
- 导出到 `~/.ssh`、`~/.kube` 或写入 `~/.ssh/config` 的文件是与系统工具兼容的普通文件（即使权限为 `0600` / `0700`），同用户进程与 AI Agent 仍可读取，**不属于保险库的安全边界**。需要限制 Agent 获取凭据时，请保持密钥留在保险库中不导出，只通过内建终端或 MCP 白名单操作。
- 保险库主密码遗失无法恢复；仅支持单机单用户使用，数据目录不做跨设备同步。

## 数据位置

| 平台 | 默认数据目录 |
| --- | --- |
| macOS | `~/Library/Application Support/Keybox` |
| Linux | `$XDG_DATA_HOME/keybox` 或 `~/.local/share/keybox` |
| Windows | `%APPDATA%\Keybox` |

- 数据目录权限 `0700`，数据库 `keybox.db` 权限 `0600`，启用 WAL 与 `PRAGMA secure_delete = ON`。
- SQLite 中全部用户数据字段（密钥/主机/分组/导出部署/端口映射/kubeconfig 元数据/审计日志/MCP 审批与规则）均以保险库密钥字段级加密保存，不保存明文私钥、口令、主机密码、主机名、备注、命令列表或审计正文；仅 ID、时间戳、端口、计数、状态枚举与文件内容哈希等结构列保持明文。

## 保险库加密

- 主密码经内存硬 **scrypt**（默认 `N=131072, r=8, p=1`，约 128 MiB 内存开销，16 字节随机盐）派生 32 字节主密钥；主密码至少 12 个字符，拒绝常见弱口令与 `password` / `123456` / `qwerty` 等模式。
- 兼容旧版 **PBKDF2-HMAC-SHA256**（默认 600,000 次迭代）保险库：使用主密码成功解锁旧库时会在事务内把全部加密字段重新加密为 scrypt 密钥并升级 meta 中的 KDF 参数（同时停用需重新启用的 Touch ID 包装密钥）；旧库升级失败时回退使用旧密钥解锁，不阻塞主密码恢复。
- 每条敏感数据（私钥 PEM、密钥口令、主机密码）都用独立的 96 位随机 nonce 做 **AES-256-GCM** 加密，密文格式 `v1:<nonce_b64>:<ciphertext+tag_b64>`。
- 通过一个用主密钥加密的校验值验证主密码；错误主密码返回统一错误并逐次增加短暂延迟。
- 锁定保险库时安全擦除内存中的主密钥；锁定后所有密钥、主机、日志接口返回 `vault_locked`。到期清理线程不需要解密私钥即可撤销过期密钥并清理未修改的部署文件。
- 修改主密码会重新派生密钥，并在事务中重新加密全部私钥、密钥口令与主机密码。

## SQLite 数据加密存储

- **字段级 AES-256-GCM**：除私钥、密钥口令、主机密码、sudo 密码、kubeconfig 正文与 MCP 令牌密文等既有密文字段外，所有用户数据文本列在写入 SQLite 前都使用主密码派生的保险库密钥加密，读取时在服务层解密（`db_encrypt_text` / `db_decrypt_text`）。覆盖：`keys`（`name`、`type_id`、`comment`、`public_key`、`fingerprint`、`notes`）、`hosts`（`name`、`hostname`、`username`、`notes`、`mac_address`、探测错误（兼容字段 Banner 保持为空））、`host_groups.name`、`deployments`（`path`、`public_path`）、`port_forwards`（`name`、`remote_host`、`creator_fingerprint_hash`）、`kube_configs`（`name`、`filename`、`current_context`、`server` 及 `content_enc`）、`audit_log`（`action`、`entity_type`、`subject`、`detail`）、`request_log`（`source`、`method`、`path`、`query`、`operation`、`client`、`payload`、`error_code`、`error_message`）、`ai_config`（`base_url`、`api_key_enc`、`model`）、`mcp_grants`（`token_hash`、`token_enc`、客户端名称 / 版本、`scopes_json`、`commands_json`、`request_id`、`fingerprint_hash`）与 `mcp_auto_rules`（`fingerprint_hash`、客户端名称 / 版本）。
- **随机与确定性密文**：普通字段使用 96 位随机 nonce 的 GCM 密文（`v1:<nonce>:<ct+tag>`）；需要保留等值查询 / 唯一索引的字段（密钥指纹、主机 name / hostname / username / mac_address、部署 path、kubeconfig filename）使用由密钥与明文派生的确定性 nonce（`v1d:<nonce>:<ct+tag>`），写入与查询参数使用相同加密方式，因此 `WHERE` 等值匹配与 `UNIQUE` 约束继续生效。确定性加密会暴露“两个字段值是否相同”，其余字段每次写入密文不同。
- **隔离与回退**：结构列（各表 `id`、外键、时间戳、端口、`bits`、计数、`status` / `probe_status` / `kind` / `auth_type` 等枚举、文件内容 SHA-256 哈希、`meta` 中的 KDF salt / iterations / verifier / 自动锁配置）保持明文用于关联、排序与约束；SQLite schema 结构与这些列可见。读取时若字段不是 `v1:` / `v1d:` 前缀会按旧版明文兼容处理，保险库解锁（`unlock_vault` / `setup_vault`）后自动把旧库中的明文字段加密迁移（`encrypt_legacy_sql_fields_locked`）。
- **重加密与权限**：更换主密码时在一个事务内对所有加密列执行解密再用新密钥重新加密（`transform_sql_fields`，同时保留 `v1d:` 字段的确定性模式），覆盖私钥、口令、主机 / sudo 密码、kubeconfig 密文与元数据、部署 / 端口映射、审计日志及 MCP 授权 / 规则（包括 token 密文）。数据库与 WAL/SHM 文件权限 `0600`，启用 `PRAGMA secure_delete = ON`；加密依赖已解锁的保险库主密钥，锁定后不提供任何解密接口。

## OpenSSH 私钥格式

- 生成的私钥为 `openssh-key-v1` 容器：
  - 无口令：`cipher=none`、`kdf=none`；
  - 有口令：`cipher=aes256-ctr`、`kdf=bcrypt`，`bcrypt_pbkdf`（16 轮）派生 32 字节加密密钥与 16 字节 IV。
- 支持生成的类型：`ssh-ed25519`、`ssh-rsa`（3072 / 4096）、`ecdsa-sha2-nistp256/384/521`。
- 导入时可解析：
  - OpenSSH 格式（未加密，或 `aes128/192/256-ctr`、`aes128/192/256-cbc` + `bcrypt` 加密，支持常见的外部 `ssh-keygen` 产物）；
  - 未加密的传统 PEM（PKCS#1 / PKCS#8）会转换为 OpenSSH 格式后入库；
  - 不支持 `chacha20-poly1305@openssh.com` 加密的 OpenSSH 私钥与加密的传统 PEM，导入时会得到明确错误。
- 自动生成的口令为 24 位随机字符，按 4 位分组并用 `-` 连接（约 141 位熵），保证同时包含大小写字母、数字与符号，排除 `0/O/1/l/I` 等易混淆字符。

## 主界面自动锁定与指纹解锁

- **两级锁定模型**：`Service::lock_vault()` / `POST /api/vault/lock` 为完全锁定（清空主密钥、关闭内建 SSH/Pod 会话与隧道、撤销全部 MCP 授权）；`Service::lock_ui()` / `POST /api/ui/lock` 为仅锁定主界面——`unlocked` 保持 `true`、`ui_locked` 变为 `true`，保险库密钥、端口映射隧道、SSH/Pod 会话与 MCP 授权全部保留。`status` 新增 `ui_locked`、`mcp_pending_requests`（锁屏可安全读取的待处理数量提示，不含请求详情）、`auto_lock_seconds`、`biometric_available`。完全锁定后 `ui_locked` 自动复位为 `false`。
- **UI 锁定期间的访问控制**：`/api/*` 在 `ui_locked` 时仅允许 `GET /api/status`、`POST /api/ui/lock`、`POST /api/ui/unlock`、`POST /api/ui/unlock-biometric`、`POST /api/vault/lock`，其余返回 `423 ui_locked`（包括 `GET /api/mcp/requests`、`POST /api/mcp/requests/:id/approve|deny`、主机合并审批、密码箱、审计等）。锁屏不再挂载 MCP 授权弹窗，只根据 `status.mcp_pending_requests` 显示待处理数量提示；`/mcp` 的 `ping`、`tools/list`、`tools/call` 等已授权调用的鉴权与执行继续有效（不检查 `ui_locked`）；未携带令牌的 `initialize` 与 `POST /mcp/auth/request` 不暴露锁定状态：锁定期间安全策略「允许」与请求者指纹自动授权规则命中的请求仍会照常自动批准并发放令牌；仅需人工确认的请求进入 pending（不弹授权弹窗），解锁后再处理；审批 / 拒绝 / 授权与规则管理等 UI 接口在锁定期间一律拒绝。解锁 UI 不改变任何授权或令牌状态。
- **密码与指纹解锁**：`POST /api/ui/unlock {password}` 使用与解锁保险库相同的当前 KDF（scrypt / 旧版 PBKDF2）+ AES-GCM verifier 校验主密码（不重新派生或替换保险库密钥），成功后仅把 `ui_locked` 置回 `false`。密码错误时会在数据库 meta 中持久化失败计数与截止时间（`vault_unlock_failures` / `vault_unlock_blocked_until_ms`），按 300ms 起步、指数增长至最长 30 秒退避；退避跨进程重启继续生效，成功解锁 / 创建保险库 / 修改主密码后清零。`POST /api/ui/unlock-biometric` 先检查“保险库已解锁且界面已锁定”与 `platform_auth::biometric_available()`，随后调用 macOS `LAContext` 的 `LAPolicyDeviceOwnerAuthenticationWithBiometrics` 弹出系统 Touch ID 验证；取消返回 `biometric_cancelled`，失败返回 `biometric_failed`，成功清除 `ui_locked`。**保险库锁屏指纹解锁**：`POST /api/vault/unlock-biometric` 在保险库已锁定时先做 Touch ID 验证，再读取登录钥匙串中的 32 字节包装密钥（`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`）解开数据库 meta 中的 AES-256-GCM 包装密文得到保险库密钥，并用主密码 verifier 校验；包装密钥或密文缺失 / 不匹配时自动停用指纹解锁并返回错误（需回退主密码）。`POST /api/vault/biometric/enable` 仅在保险库已解锁且 Touch ID 可用时启用并写入包装密钥与密文；`POST /api/vault/biometric/disable` 删除钥匙串项并清空密文与启用标记。主密码更换时同步重新生成包装密钥与密文；由于本地未签名二进制无法使用需要 entitlement 的 `kSecAccessControl` 项，Touch ID 由 `LocalAuthentication` 强制校验，包装密钥由系统登录钥匙串与本机账户权限保护。非 macOS 平台或未启用 Touch ID 时 `biometric_available=false`，相关接口返回 `biometric_unavailable`（不提供调试绕过开关）。
- **自动锁定**：`PUT /api/ui/settings {auto_lock_seconds}`（0=关闭，1–86400 秒，默认 900）写入数据库 meta；前端在已解锁且未锁定时监听 `pointerdown`/`pointermove`/`keydown`/`wheel`/`touchstart` 重置空闲计时，每秒检查达到阈值后调用 `POST /api/ui/lock` 并立即卸载界面内容与本地状态（密钥、主机、审计、扫描结果、弹窗）。后台 WebView 定时器被节流时最迟在下一次计时回调触发锁定。
- **审计**：`ui.lock`（主界面锁定）、`ui.unlock`（主密码或 macOS 指纹解锁）、`ui.settings`（自动锁定时间变更）只记录元数据，不含主密码或生物识别数据。

## 文件与接口防护

- 导出：私钥 `0600`、公钥 `0644`；新建 `~/.ssh` 目录时设为 `0700`。写入使用 `O_NOFOLLOW`，若目标路径是符号链接、目录或其他非普通文件则拒绝写入（即使 `overwrite=true`）。
- 覆盖已有文件必须显式传入 `overwrite=true`；界面会先展示冲突提示再由用户确认。
- 导入：只读取 `~/.ssh` 目录下的普通文件，不跟随符号链接；不修改 `config`、`known_hosts`、`authorized_keys` 等非密钥文件。
- 清理部署文件（到期、撤销、轮换、手动移除）前会比较内容哈希：文件若在导出后被修改或替换为非普通文件，则保留文件并给出警告；强制移除只会删除普通文件。
- 轮换时不覆盖被用户修改过的旧部署文件；旧密钥立即变为「已轮换」，不能再导出。
- HTTP 服务只绑定 `127.0.0.1`；`/api/*` 每个请求校验随机访问令牌与 `Host`（仅 `127.0.0.1` / `localhost` / `[::1]`），`/mcp*` 同样校验 `Host` 并依赖独立 Agent 令牌与弹窗授权，拒绝 DNS Rebinding；界面响应带严格 CSP（`default-src 'self'`，无外部资源）。MCP `scp_upload` / `scp_download` 要求精确批准的绝对路径、拒绝本机符号链接 / 目录目标，且审计日志不写入凭据或文件内容。
- 活动日志、请求审计日志与错误信息不写入任何私钥、口令、密码、令牌或原始请求者指纹；请求日志载荷在写入前递归脱敏，文本中的常见凭据模式替换为 `[REDACTED]`，并跳过终端输入流与成功的高频只读轮询；终端命令输出、响应正文与请求头令牌不落库。
