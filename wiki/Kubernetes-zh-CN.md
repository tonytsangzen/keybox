[English](Kubernetes) | **简体中文**

# Kubernetes

完整细节见 `docs/zh-CN/kubernetes.md`、`docs/zh-CN/limitations.md`。

## kubeconfig 保险库

- 扫描 `.kube` 目录顶层普通文件（可用 `--kube-dir` 指定；跳过子目录 / 缓存与符号链接；单文件上限 1 MiB）。
- 解析当前上下文、集群 / 上下文 / 用户数量与 server 地址；标记已导入 / 可导入 / 将更新 / 无法导入。
- 导入内容以 AES-256-GCM 加密保存（`kube_configs.content_enc`），数据库摘要不含令牌或证书。按内容 SHA-256 去重；同名内容变化时更新已有记录。
- 导出写入普通文件（`0600`、`O_NOFOLLOW`、新建目录 `0700`）；内容相同视为成功且不重写；内容不同需显式确认覆盖；删除保险库记录不影响本地文件。

## 集群入口与结构化编辑

- 每个 kubeconfig 当前上下文对应一张卡片，展示文件名、当前上下文、server、集群规模与跳板机状态。
- 「编辑条目」将 kubeconfig 解析为结构化字段逐项编辑：顶层字段、clusters（`server`、TLS 字段、CA 数据、额外字段）、contexts（cluster / user 引用、namespace）、users（token、tokenFile、用户名 / 密码、客户端证书 / 私钥、嵌套 `exec` / `auth-provider`、数组与对象）。
- 敏感字段默认打码；重命名上下文 / 集群 / 用户自动同步 `current-context` 与引用关系。
- 保存前校验：至少一个集群与上下文、名称唯一、引用存在、字段类型正确、当前上下文非空且有效。
- 结构化保存按原格式重新序列化（YAML 字符串双引号、键排序、丢弃注释；JSON `dump(2)`），重新加密并更新 SHA-256 / 大小 / 当前上下文 / server / 计数；与已有配置重复返回 409 `conflict`。
- 仅传 `current_context` 时仍只改写顶层字段，保留 YAML 原行 / 注释 / BOM / CRLF。
- 保存成功后关闭该集群 Pod 终端会话与旧跳板隧道。

## 经跳板机访问集群 API

- 配置跳板机只能选择已开启跳板机角色的主机（否则 `jump_invalid`）。
- `kubectl` 经完整跳板链（每跳校验 known_hosts）建立内部临时 SSH 隧道，监听 `127.0.0.1` 随机端口。
- kubectl 使用完整临时 kubeconfig，通过 `--server https://127.0.0.1:<port>` 指向本地隧道，并对 HTTPS 附加 `--tls-server-name <原集群主机>` 保持证书校验不降级。
- 隧道仅在进程内按集群复用；修改配置、删除集群、锁定保险库或退出时自动停止。

## Pods

- `GET /api/kube/configs/:id/pods` 固定执行 `kubectl get pods --all-namespaces -o json`（20 秒超时），生成 Pod 卡片：阶段、Ready 分数、重启次数、节点、Pod IP、运行时长、容器、等待 / 终止原因。
- 支持「刷新 Pods」；错误映射为 `kubectl_failed` / `kubectl_timeout` 并给出重试入口。

## 内建 Pod 终端

- `POST /api/kube/configs/:id/pods/sessions` 校验 namespace / pod / container（上限 63 / 253，禁止空白、斜杠与 `-` 开头）。
- 在 `<数据目录>/tmp/connect` 写入临时 kubeconfig（目录 `0700`、文件 `0600`、随机文件名），在本地 PTY 中运行 `kubectl exec -it`（优先 bash，否则 sh），通过 SSE 流式传输（`/stream`、base64 `/input`、`/resize`）。
- 子进程退出或会话关闭时停止 kubectl、删除临时 kubeconfig 并发送退出事件；超过 24 小时的残留文件在下次连接时清理。
- 系统终端方式保留在 `POST /api/kube/configs/:id/pods/connect`（脚本 `trap` 清理临时 kubeconfig）。

## 安全规则

- MCP `kubectl` 与 Pod 探测 / 终端统一经 `kube_ops` 在 `<数据目录>/tmp/kube` 生成临时 kubeconfig（目录 `0700`、`0600`、`O_NOFOLLOW`，用后立即删除）。
- 禁止本机认证插件执行：任一 `users[].user` 包含 `exec` 或 `auth-provider` 时，所有路径返回 409 `kube_local_auth_forbidden`，不启动 kubectl 且不执行插件；需改用静态令牌或客户端证书。
- kubectl 默认取 PATH 中 `kubectl`，可用 `KEYBOX_KUBECTL` 指定。
