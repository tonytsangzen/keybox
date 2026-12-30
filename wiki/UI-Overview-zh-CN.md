[English](UI-Overview) | **简体中文**

# UI 界面概览

Keybox 是一个原生桌面应用：左侧为深色导航栏，右侧为浅色工作区。本页截图使用合成演示数据（如 `example.com`、`10.10.0.x`、`demo-cluster` 与虚构口令），不包含任何真实密钥、主机或凭据。

> **设计原则：** 界面让安全边界可见——保险库锁定时不渲染任何内容，敏感字段默认掩码、按需显式查看，MCP 请求完整列出命令清单与风险提示，安全策略在全局、分组、设备三层明确展示允许 / 禁止 / 审批。

## 锁屏与解锁保险库

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-lock.png" alt="Keybox 锁屏界面，支持主密码与 Touch ID 解锁" width="100%">
</p>

保险库初始保持锁定。输入主密码解锁；macOS 上启用生物识别后也可使用 Touch ID。锁屏会说明数据仅保存在本机，显示密钥与主机数量，并提示本次解锁后是否启用 Touch ID。锁定状态下不会渲染任何保险库数据。

## 工作台总览

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-dashboard.png" alt="Keybox 工作台总览：保险库摘要、活跃密钥、主机、轮换提醒与最近活动" width="100%">
</p>

工作台汇总当前保险库状态：活跃密钥、到期待轮换、远程主机以及已部署到 `~/.ssh` 的数量。临时密钥面板显示剩余有效期，轮换提醒与最近活动列表展示密钥、主机与保险库的关键变更。左侧导航包含：总览、密钥、远程主机、密码箱、代理设置、Kubernetes、端口映射、SSH 终端、MCP 接口、活动日志与设置。

## 密钥

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-keys.png" alt="Keybox 密钥列表：算法、指纹、口令状态、生命周期与导出操作" width="100%">
</p>

密钥页列出保险库中的每把密钥，包括算法、SHA-256 指纹、状态、口令状态与生命周期（长期有效、轮换周期或临时倒计时）。筛选支持全部、活跃、临时、待轮换与已停用。这里可以新建密钥或临时密钥，每行提供显式导出与轮换操作。导出文件是普通文件，不属于保险库隔离边界。

## 远程主机

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-hosts.png" alt="Keybox 远程主机卡片：分组、跳板机标记与快捷操作" width="100%">
</p>

远程主机按 Production、Staging 等分组管理，支持搜索、状态筛选与排序。每张卡片显示主机名、地址、用户、绑定的密钥或密码来源、跳板机关系，以及连接、连通性探测、打开终端、传输文件、编辑与删除等快捷操作。卡片列表不会显示主机凭据本身。

## 账号密码保管箱

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-passwords.png" alt="Keybox 账号密码保管箱：分组、掩码密码与 MCP 授权标签" width="100%">
</p>

密码箱保存账号条目的名称、账号、密码、地址、分组与备注。卡片默认隐藏密码，按需提供查看、复制密码与复制账号操作。每个条目还会显示 MCP 授权标签（例如禁止），让逐条目的 Agent 访问策略一目了然。

## Kubernetes

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-kubernetes.png" alt="Keybox Kubernetes 集群入口：kubeconfig 元数据、跳板代理选项与 Pods 入口" width="100%">
</p>

Kubernetes 页管理导入保险库的 kubeconfig 文件。每个集群入口显示当前上下文、API 服务器、集群 / 上下文 / 用户数量、连接方式（直连或经跳板机），并提供编辑、配置跳板机、导出与删除操作。点击入口可进入 Pods 视图，通过内建 Pod 终端访问容器。

## 内建 SSH 终端

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-terminal.png" alt="Keybox 内建 SSH 终端欢迎界面" width="100%">
</p>

内建 SSH 终端提供标签页式会话，使用 `xterm.js` 渲染、`libssh2` 传输。凭据直接从保险库加载，无需手动复制私钥或密码到终端。支持将本机文件或文件夹直接拖入终端上传，支持 SCP / SFTP 传输；首次连接某主机时会先要求确认主机指纹，确认后写入 Keybox 自己的 `known_hosts` 数据库。

## 端口映射

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-forwards.png" alt="Keybox SSH 端口映射规则：仅监听本机回环并经跳板机转发" width="100%">
</p>

端口映射规则把本机回环端口（`127.0.0.1`）经 SSH 主机或跳板链转发到内网目标，例如经 `prod-bastion` 转发 `127.0.0.1:15432 -> 127.0.0.1:5432`。卡片显示运行状态、活动连接数与累计连接数，并提供启动、编辑与删除控制。监听仅绑定回环地址，每个入站连接都会单独建立经过认证的 SSH 会话。

## MCP 接口

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-mcp.png" alt="Keybox MCP 页面：本机回环端点、Agent 配置示例与 curl 示例" width="100%">
</p>

MCP 页面展示仅监听本机回环的端点、发起授权请求与轮询状态的 URL，以及 Bearer 认证方式。页面提供可复制的 Agent 配置片段与 curl 示例，外部 Agent 无需接触保险库凭据即可接入。待处理请求与已批准授权在应用内保持可见，保险库锁定时立即撤销。

## MCP 客户端授权弹窗

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-mcp-dialog.png" alt="Keybox MCP 客户端授权弹窗：请求命令列表、风险提示、授权时长与允许或拒绝按钮" width="100%">
</p>

每次 MCP 授权请求都会弹出全局审批弹窗，列出客户端身份、请求者留言、风险提示以及申请执行的完整命令列表。示例中 Agent 请求执行 `list_hosts` 与带 sudo 的 `ssh_exec`（在 `web-01` 上执行 `systemctl restart web`），因此弹窗标出了两项高风险原因。用户选择授权有效期并显式允许或拒绝；允许后只会签发受限于这些精确命令的短时令牌。

## 安全策略

<p align="center">
  <img src="https://raw.githubusercontent.com/wiki/tonytsangzen/keybox/images/ui-settings-security.png" alt="Keybox 安全策略设置：全局默认与分组覆盖，按风险等级和 SSH 接管配置允许 / 禁止 / 审批" width="100%">
</p>

安全策略编辑器可分别为各风险等级（无风险、低风险、高风险）与系统 SSH 接管配置允许 / 禁止 / 审批。策略可在全局设置默认值、按主机分组覆盖、再按设备覆盖；未设置的级别向上继承，优先级明确为设备覆盖分组、分组覆盖全局。

## 相关页面

- [功能概览](Features-zh-CN)
- [Agent 权限与隔离](Agent-Isolation-zh-CN)
- [安全模型](Security-zh-CN)
- [MCP](MCP-zh-CN)
- [SSH 与终端](SSH-and-Terminal-zh-CN)
- [Kubernetes](Kubernetes-zh-CN)
