[English](Agent-Isolation) | **简体中文**

# 为管控 Agent 权限而生：Agent 风险与隔离

Keybox 不是为了让 Agent 更强，而是为了在把 SSH / Kubernetes 能力交给大模型与外部 Agent 时，仍然守住一条边界：

**密钥、口令与 kubeconfig 只进入本机加密保险库和受控连接；Agent 拿不到凭据明文，只能请求执行被明确批准的具名命令。**

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/agent-isolation-zh-CN.svg" alt="Agent 风险与 Keybox 隔离边界" width="100%">
</p>

## 为什么必须隔离 Agent

当 Agent 可以调用工具、执行 Shell、访问服务器时，它的风险不再只是"回答错问题"，而是会变成生产环境上的真实操作。

| Agent 风险 | 典型场景 | 可能的后果 | Keybox 的隔离措施 |
| --- | --- | --- | --- |
| 提示注入与越权指令 | Agent 读取网页、Issue 或仓库内容后被诱导执行未授权命令 | 在服务器或集群上执行未经批准的操作 | 明确命令列表、精确匹配、人工审批；未列入命令返回 `-32004` 且不执行 |
| 密钥与令牌外泄 | `~/.ssh` 私钥、`~/.kube` 配置、环境变量或日志进入模型上下文 | 凭据永久泄露，影响超出当前任务范围 | 凭据只保存在保险库；Agent 只拿到工具输出；秘密不进入 Prompt 与日志 |
| 横向移动与破坏性误操作 | 一次合法登录被放大为批量改配置、删数据、重启服务或跨主机跳转 | 故障影响面扩散到多台主机或集群 | 设备范围、sudo 标记匹配、风险提示、AI 安全预审核、逐请求审批 |
| 缺少审计的黑盒 | 没有最小权限与逐条确认，难以追溯谁在何时执行了什么 | 事故无法复盘与归因 | 脱敏活动 / 请求日志、明确授权记录；锁定保险库立即撤销令牌 |

## Agent 操作如何被管控

```mermaid
flowchart LR
  Agent["Agent / 大模型"] -->|"只能提交明确命令的申请"| Gate["Keybox 管控边界<br/>命令白名单 · 时长与设备范围<br/>风险预审核 · 人工审批"]
  Gate -->|"仅针对已批准命令的短时令牌"| Exec["受控执行<br/>SSH / kubectl / 端口映射"]
  Vault[("本机加密保险库<br/>AES-256-GCM")] -->|"仅在进程内存短暂解密，用后清零"| Exec
```

Agent 不会直接拿着保险库凭据访问 SSH 或 Kubernetes。它只能和 Keybox 对话，由 Keybox 判断某个具体的、已被授权的动作是否可以执行。

## 四层隔离

```mermaid
flowchart TB
  subgraph Untrusted["不可信：Agent / 大模型 / IDE 插件"]
    Input["网页、Issue、仓库内容<br/>可能存在提示注入"] -.-> Request["工具调用请求"]
  end

  subgraph Control["Keybox 管控边界"]
    direction TB
    Endpoint["仅监听回环的 MCP 端点<br/>127.0.0.1:17321"]
    Match["精确命令白名单<br/>主机 + 命令原文 + sudo 标记 + kubectl 参数"]
    Review["风险分析 + 可选 AI 安全预审核"]
    Grant["人工审批 / 请求者指纹自动授权<br/>时长 + 设备范围 + 命令范围"]
    Endpoint --> Match --> Review --> Grant
  end

  subgraph Runtime["受控执行"]
    SSH["libssh2 SSH / 跳板隧道 / SFTP / SCP"]
    Kube["kubectl / Pod 终端<br/>临时 kubeconfig 0600，用后删除"]
    Local["sudo 经 stdin 提供密码 / 端口映射固定监听 127.0.0.1"]
  end

  Vault[("加密保险库<br/>私钥、口令、密码、kubeconfig")]
  Request --> Endpoint
  Grant -->|"仅限精确批准的具名命令"| Runtime
  Vault -->|"凭据只在 Keybox 进程内存中短暂解密"| Runtime
```

1. **凭据隔离** — 主密码经 scrypt 派生密钥，私钥、口令、主机 / sudo 密码、密码箱条目与 kubeconfig 使用 AES-256-GCM 字段级加密。Agent 只能获得执行输出，永远拿不到凭据明文。
2. **权限隔离** — 每个 MCP 授权请求必须携带明确的命令列表（1–64 条）、授权时长与请求者指纹。`ssh_exec` 精确匹配主机 ID + 命令原文 + `sudo` 标记；`kubectl` 精确匹配解析后的配置 ID + 参数数组；未授权工具返回 `-32002`，未列入命令返回 `-32004` 且不执行；密码箱取密始终强制人工审批。
3. **执行隔离** — 凭据只在 Keybox 进程内存中短暂解密，用后安全清零。sudo 密码经 `sudo -S` 标准输入提供而非命令行；跳板隧道与仅监听 `127.0.0.1` 的端口映射由 Keybox 托管；临时 kubeconfig 权限 `0600` 且用后删除；本机 kubectl 认证插件（`exec` / `auth-provider`）一律阻止。
4. **审计与锁定** — 活动日志与请求审计日志递归脱敏。锁定主界面不影响已授权调用，但阻止新的审批；完全锁定保险库会立即撤销全部 MCP 令牌与自动授权规则。

## 威胁模型与边界

**Keybox 旨在限制不可信或被攻陷的 Agent 能获取什么、能做什么：**

- Agent 无法从保险库或 MCP 工具读取私钥、口令、主机密码或 kubeconfig 正文。
- 即使被提示注入或更换参数，Agent 也无法执行批准命令列表之外的命令。
- Agent 无法静默提权到 sudo，或访问已批准设备范围之外的其他主机 / 集群。
- 锁定保险库即撤销令牌；敏感数据不进入日志与错误信息。

**Keybox 不承诺防护：**

- 同用户进程读取导出文件：导出到 `~/.ssh` 的私钥、导出到 `~/.kube` 的 kubeconfig 以及写入 `~/.ssh/config` 的条目都是普通文件，同用户进程与 AI Agent 仍可读取，**不属于保险库隔离边界**。
- 已取得已解锁主密钥、Keybox 进程内存、root 权限，或使用弱 / 被盗主密码的攻击者。
- 已被用户批准宽泛命令与破坏性操作的 Agent——授权只是限制白名单，用户仍需核对批准内容。

> **实践原则：** 如果目标是限制 Agent 获取凭据，请保持密钥留在保险库中，只通过内建终端或 MCP 白名单操作，不要把私钥导出给 Agent 使用。

## 相关页面

- [安全模型](Security-zh-CN)
- [MCP](MCP-zh-CN)
- [SSH 与终端](SSH-and-Terminal-zh-CN)
- [Kubernetes](Kubernetes-zh-CN)
- [已知限制](Limitations-zh-CN)
