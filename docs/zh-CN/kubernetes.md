[English](../kubernetes.md) | **简体中文**

# Kubernetes 与 kubeconfig


本文档覆盖 `.kube` 目录 kubeconfig 保险库、集群入口跳板隧道、Pods 管理与内建 Pod 终端。
功能清单见 [功能详解](features.md)，端点定义见 [HTTP API](api.md)。

## `.kube` kubeconfig 保险库

- kubeconfig 可能包含集群访问令牌、客户端证书与私钥，Keybox 仅在保险库中保存其 AES-256-GCM 密文（`kube_configs.content_enc`）；数据库中的摘要列仅包含文件名、大小、SHA-256、当前上下文名称与集群 / 上下文 / 用户数量，不包含令牌或证书。列表接口、`.kube` 扫描候选与活动日志只展示摘要与指纹；`GET /api/kube/configs/:id` 在已解锁且未锁定主界面的 UI 会话（需界面令牌）下额外返回结构化 `kubeconfig` 字段供「编辑条目」逐项编辑（包含访问令牌、证书与私钥数据）；MCP Agent 工具、待处理请求、Pod 终端临时文件与审计日志始终不暴露该结构化内容，界面默认对敏感字段打码显示，主界面锁定时除状态 / 解锁 / 完全锁定保险库接口外所有 `/api/*` 返回 423（含 MCP 审批接口与主机合并审批），关闭弹窗即卸载内容。
- 扫描只读取 `.kube` 目录顶层的普通文件（不递归缓存子目录，跳过符号链接与非普通文件，忽略超过 1 MiB 的文件），通过内容 SHA-256 去重：相同内容不会重复导入；同名但内容变化时更新已有保险库记录并重新加密。文件名限制为 1–100 个字符（字母、数字、`.`、`_`、`-`），防止路径穿越。
- 导出把文件写到 `.kube` 目录的普通文件（新建目录 `0700`、文件 `0600`），使用 `O_NOFOLLOW` 写入并校验目标不是符号链接 / 目录；若目标已存在且内容完全一致则直接返回成功且不重写；内容不同时默认以 `file_exists` 拒绝，必须显式 `overwrite=true`（界面展示冲突确认）；删除保险库记录不会触碰本地文件。
- **修改条目（结构化逐项编辑）**：`GET /api/kube/configs/:id` 在原有元数据与 `available_contexts` 之外返回 `format`（`yaml` / `json`）与 `kubeconfig`（结构化对象，包含全部顶层字段、`clusters` / `contexts` / `users` 项及其嵌套字段与凭据）；`available_contexts` 仍只含名称 / 集群 / server / 是否当前。`PATCH /api/kube/configs/:id` 可修改名称（去首尾空白后 1–100 字符、禁止控制字符）、调整跳板机，并在未同时传 `current_context` 时通过 `kubeconfig` 对象整体保存结构化编辑结果。保存前校验：顶层必须为对象；`clusters` / `contexts` 至少各一项；每项必须为对象且 `name` 非空唯一、无控制字符；`clusters[].cluster` 与 `contexts[].context` 必须为对象，已知字符串字段必须为字符串、`insecure-skip-tls-verify` 必须为布尔值；每个上下文必须引用已有集群，非空 `user` 必须引用已有用户；`current-context` 必须非空且存在于上下文中。校验通过后按原格式重新生成文本：YAML 由结构化序列化器输出（字符串统一双引号转义、键按字典序、丢弃原注释与空行），JSON 用 `json.dump(2)` 输出（不保留原缩进 / 空白）；随后重新解析校验并重新以 AES-256-GCM 加密保存，同步更新 SHA-256、大小、当前上下文、集群 server 与计数；若新内容 SHA-256 与另一条已有配置相同则返回 409 `conflict`，不写入任何内容。仅修改名称 / 跳板机而不传 `kubeconfig` 时保留原始内容字节不变；仅传 `current_context` 时仍走兼容路径只改写顶层 `current-context`（YAML 保留其余行 / 注释 / BOM / CRLF）。明文与序列化文本只在进程内存中存在并在使用后清零；审计 `kube_config.update` 只记录名称、当前上下文与计数，不包含任何 kubeconfig 字段或凭据。

## Kubernetes 集群入口、跳板机与 Pods 安全模型

- **集群卡片与跳板机**：每个保险库中的 kubeconfig 对应一张集群入口卡片，数据库新增 `server`（由当前上下文 `contexts[].context.cluster` → `clusters[].name` → `clusters[].cluster.server` 解析；旧数据读取时自动从密文回填）与 `jump_host_id`（外键 `hosts(id) ON DELETE SET NULL`）列。配置跳板机只能选择已开启「跳板机」角色的主机（`jump_invalid`），删除该主机后引用自动清空并回退直连。
- **编辑条目**：`PATCH /api/kube/configs/:id` 一次可同时提交 `name` / `current_context` / `jump_host_id` / `kubeconfig`（至少一项；`current_context` 与 `kubeconfig` 互斥）；名称与 kubeconfig 内容修改记录 `kube_config.update` 审计（仅名称、当前上下文与计数，不含字段值），仅修改跳板机时仍记录 `kube_config.jump`。结构化编辑会重新解析并更新集群 server 与计数，卡片与 Pods 探测随新配置生效；接口成功后服务端关闭该集群的 Pod 终端会话并停止旧跳板隧道，避免继续使用旧集群配置。所有校验（名称、字段类型、引用完整性、跳板机角色、内容冲突）都在写入数据库前完成，失败不会留下部分更新。界面编辑器实时检查引用完整性并提示悬空引用，重命名上下文 / 集群 / 用户时自动联动更新 `current-context` 与上下文引用。
- **经跳板机访问集群 API**：集群配置跳板机后，`kube_ops::run_kubectl` 会通过所选主机的完整连接链（自动包含其自身多级跳板，每跳仍执行 known_hosts 校验）建立**内部临时 SSH 隧道**（`SshClientManager::ensure_ephemeral_tunnel`，监听 `127.0.0.1` 随机端口，每次连接经 `direct-tcpip` 转发到 kubeconfig 解析出的集群 server 主机 / 端口）；`kubectl` 仍使用完整临时 kubeconfig 与 CA / 客户端证书，但通过 `--server https://127.0.0.1:<port>` 指向本地隧道，并对 HTTPS 附加 `--tls-server-name <原集群主机名>` 保持证书校验不降级。隧道仅在本进程内按集群复用；修改 / 清除跳板机、删除集群入口、删除跳板机主机、锁定保险库或退出时自动停止并关闭监听。
- **Pod 探测**：`GET /api/kube/configs/:id/pods` 仅执行固定的 `kubectl get pods --all-namespaces -o json`（超时 20 秒），把结果解析为结构化 Pod 卡片数据；不执行用户输入参数，不在响应中返回 kubeconfig 内容或令牌；kubectl 超时 / 非零退出 / 非 JSON 输出返回 `kubectl_timeout` / `kubectl_failed`（stderr 截断）并在界面给出重试入口。
- **Pod 直接连接（内建终端）**：`POST /api/kube/configs/:id/pods/sessions` 校验 namespace / pod / container 名称（禁止空白、斜杠与 `-` 开头等，长度上限 63 / 253），拼装固定 `kubectl exec -it` 参数（`--` 后执行 `sh -c` 优先切换到 bash，否则 sh）；在 `<数据目录>/tmp/connect` 写入临时 kubeconfig（目录 `0700`、文件 `0600`、随机文件名），通过 `forkpty` 在本地伪终端运行 kubectl（子进程执行前关闭继承的文件描述符，PTY 复用集群跳板隧道参数），`PodTerminalManager` 通过 SSE（`GET /api/kube/pod-sessions/:id/stream`，事件格式与 SSH 终端一致）输出终端字节、接收 base64 输入（`/input`）与窗口尺寸（`/resize`）。子进程退出或会话关闭（关闭标签页、删除集群入口、修改跳板机、锁定保险库、退出程序）时停止子进程、移除临时 kubeconfig 并发送退出事件；超过 24 小时的残留文件在下一次连接时清理。连接动作审计为 `kube_config.pod_connect`（只记录集群 / Pod / 容器 / 是否经跳板机，不记录 kubeconfig 内容或命令全文）。系统终端方式仍保留在 `POST /api/kube/configs/:id/pods/connect`（脚本 `trap` 在退出 / 挂断时清理临时 kubeconfig）。
- **临时 kubeconfig 统一管理**：MCP `kubectl` 与集群 Pod 探测 / 连接统一由 `kube_ops` 生成 `<数据目录>/tmp/kube/kube-<随机>.yaml`（`0700` 目录、`0600`、`O_NOFOLLOW` 写入，执行结束立即删除），并遵循集群卡片配置的跳板机隧道。
- **禁止本机认证插件执行**：所有 Pods 列表、MCP kubectl、系统终端与内建 Pod 终端路径在启动 `kubectl` 前统一解析 kubeconfig；只要任一 `users[].user` 包含 `exec` 或 `auth-provider`，即返回 409 `kube_local_auth_forbidden`，不启动 `kubectl`，也不执行插件。这样可避免看似只读的集群查询或已授权 MCP 命令触发本机任意程序；此类配置需改用静态令牌或客户端证书后才能由 Keybox 执行。结构化编辑器仍可查看 / 修改这些字段，但不会因此获得本机执行权限。
