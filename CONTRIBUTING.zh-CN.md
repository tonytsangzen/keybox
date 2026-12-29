[English](CONTRIBUTING.md) | **简体中文**

# 贡献指南

感谢你愿意为 Keybox 做出贡献。本文档说明本地开发、测试与提交 Pull Request 的基本流程。

## 开发环境

依赖与构建步骤见 [开发与构建](docs/zh-CN/development.md)。推荐先执行：

```bash
brew install cmake ninja openssl sqlite libssh2 node   # macOS 示例
./scripts/build.sh
```

`scripts/build.sh` 会依次构建前端、嵌入静态资源、编译 C++ 后端并运行 C++ 测试。

前端独立开发时，可启动无界面后端并用 Vite 代理 `/api`：

```bash
./build/keybox --no-gui --port 8787
cd web && VITE_API_TARGET=http://127.0.0.1:8787 npm run dev
```

修改 `web/src` 后必须重新构建前端（`cd web && npm run build`）再编译后端的嵌入资源，否则二进制内的界面不会更新。

## 运行测试

```bash
./scripts/test.sh
```

该脚本运行 C++ 核心测试（`ctest`）与 HTTP API 端到端测试（`node tests/e2e_api.mjs`）。测试覆盖范围见 [测试](docs/zh-CN/testing.md)。端到端测试会启动真实 `sshd` 与本机进程，并自动创建临时目录，不会修改你的真实 `~/.ssh` 与 `~/.kube`。

## 代码约定

- **分层**：`src/core` 为核心逻辑，不依赖 HTTP / UI；`src/server/api.*` 负责路由与校验；`src/app` 负责启动与 WebView 壳层。新功能优先落在 `src/core` 并补充单元测试。
- **前端**：React 19 + TypeScript + Vite，组件位于 `web/src/components` 与 `web/src/pages`，基础样式与设计令牌在 `web/src/styles.css`。
- **安全敏感改动**：涉及保险库、凭据、MCP 授权、SSH 客户端、文件写入与路径处理的改动，请同时更新相关安全模型文档，并补充拒绝路径 / 越权 / 锁定状态下的测试。
- **日志与审计**：不要向活动日志、请求审计或错误信息写入私钥、口令、密码、令牌、原始请求者指纹或 kubeconfig 正文。
- **注释与风格**：遵循现有文件风格，C++ 缩进 4 空格，前端与脚本缩进 2 空格（见 `.editorconfig`）；提交前运行测试并确保 `git diff` 不包含无关改动。

## 文档

文档位于 `docs/`，索引见 [docs/README.md](docs/zh-CN/README.md)。行为、接口、参数、环境变量或安全约束发生变化时，请同步更新对应文档。用户可见变更请记录到 [CHANGELOG.md](CHANGELOG.zh-CN.md) 的 `Unreleased` 小节。

Wiki 就绪页面位于 `wiki/`（英文页面与 `-zh-CN` 中文页面）。用户可见变更较重要时请同步更新；发布说明见 `wiki/README.md`。

## 提交 Pull Request

1. 从 `main` 创建独立分支。
2. 保持提交聚焦，提交信息说明变更目的（推荐 Conventional Commits 风格，如 `fix(mcp): ...`、`docs: ...`）。
3. 填写拉取请求模板，说明变更内容、测试方式与兼容性影响。
4. 确认所有测试通过、文档已更新、未提交任何本地数据或密钥。

提交即表示你同意以 [MIT License](LICENSE) 的条款贡献你的代码。

## 报告问题

- 普通缺陷与功能建议：使用 Issue 模板提交。
- 安全问题：不要公开提交 Issue，请按 [安全策略](SECURITY.zh-CN.md) 私下报告。
- 参与社区讨论请遵守 [行为准则](CODE_OF_CONDUCT.zh-CN.md)。
