[English](Testing) | **简体中文**

# 测试

完整测试覆盖说明与界面验证清单见 `docs/zh-CN/testing.md`。

## 运行测试

```bash
# C++ 核心测试（4286 项检查）
ctest --test-dir build --output-on-failure
# 或：./build/keybox_tests

# HTTP API 端到端测试（1730 项检查，启动真实进程）
node tests/e2e_api.mjs

# 一次运行两套测试
./scripts/test.sh
```

## 覆盖范围

### C++ 核心测试

- **保险库与加密** —— AES-256-GCM、scrypt / 旧版 PBKDF2 升级、SQLite 字段级加密、主密码更换重加密、口令生成与安全擦除。
- **密钥** —— 生成、解析、口令修改 / 验证 / 清除、轮换与撤销、临时密钥到期清理、导出权限与被修改文件保护、与真实 `ssh-keygen` 双向互操作。
- **主机与配置** —— `~/.ssh/config`（含 `Include`）与 `known_hosts` 解析、主机导入、分组、活跃状态、探测状态持久化、系统代理规则、最多 8 级跳板链与循环拒绝、sudo 密码行为。
- **内建 SSH 栈** —— 使用临时真实 `sshd` 验证内存密钥认证、PTY 与 SSE 流式输出、TOFU 与主机密钥不匹配、SFTP、SCP 批量传输、跳板链、公钥部署、端口映射与 MCP 仅创建者可删除校验。
- **Kubernetes** —— kubeconfig 摘要与 YAML / JSON 结构化往返编辑、引用校验、集群跳板隧道、Pods 解析、内建 Pod 终端会话、`0600` 临时 kubeconfig 清理。
- **MCP** —— 命令白名单校验与规范化、审批 / 过期 / 撤销、令牌认证、`ssh_exec` 与 `kubectl` 精确匹配、单文件 SCP 上传 / 下载精确路径匹配、符号链接拒绝与跳板链传输、风险提示、请求者指纹自动授权规则、不含原始秘密的跨重启持久化。
- **审计与脱敏** —— 活动与请求日志不包含秘密、原始指纹、令牌、kubeconfig 内容与密码。

### HTTP API 端到端测试

端到端测试启动真实 Keybox 进程与真实 `sshd`，覆盖令牌 / Host / CSP 校验、保险库与密钥流程、主机管理、代理传输、内建 SSH 会话与传输、MCP 固定端口隔离与授权、Kubernetes 与 Pods、主界面锁定、大模型配置、请求审计脱敏与系统 ssh 接管。

### 界面验证

开发期间使用无头 Chrome 完成界面端到端验证，包括首次使用、密钥生命周期、主机与跳板链、内建 SSH / 传输、MCP 授权弹窗与风险面板、Kubernetes 编辑器与 Pod 终端、自动锁定与 Touch ID 状态。截图见 [UI 界面概览](UI-Overview-zh-CN)，完整清单见 `docs/zh-CN/testing.md`。

## 持续集成

- `.github/workflows/ci.yml` 在 macOS 上构建前端与后端、运行 C++ 核心测试与 HTTP API 端到端测试，并在 Linux 与 Windows 上执行构建检查。
- `.github/workflows/release.yml` 在版本标签触发时构建发布制品。

## 贡献测试

- 核心逻辑放在 `src/core`，并在 `tests/test_core.cpp` 补充覆盖。
- 涉及 API、进程边界或真实 SSH / kubectl 流程的行为，在 `tests/e2e_api.mjs` 增加端到端覆盖。
- 不要提交真实密钥、密码、令牌、本地数据库或日志；使用合成或临时测试夹具。

## 相关页面

- [开发与测试](Development-and-Testing-zh-CN)
- [架构与目录结构](Architecture-zh-CN)
- [HTTP API 摘要](API-zh-CN)
- [UI 界面概览](UI-Overview-zh-CN)
