[English](Third-Party) | **简体中文**

# 第三方组件与许可

完整许可证文本与文件头位于仓库 `third_party/` 目录。参考：`docs/zh-CN/third-party.md`。

## 内置组件

| 组件 | 许可 | 用途 |
| --- | --- | --- |
| [nlohmann/json](https://github.com/nlohmann/json) | MIT | JSON 解析与序列化 |
| [cpp-httplib](https://github.com/yhirose/cpp-httplib) | MIT | 内嵌 HTTP 服务与客户端 |
| [webview/webview](https://github.com/webview/webview) | MIT | 原生桌面 WebView 壳层（WKWebView / WebView2 / WebKitGTK） |
| [xterm.js](https://xtermjs.org/)（`@xterm/xterm`、`@xterm/addon-fit`、`@xterm/addon-web-links`） | MIT | 内建终端渲染 |
| OpenBSD `bcrypt_pbkdf` 与 Blowfish 实现 | ISC / BSD-3-Clause | OpenSSH 兼容口令密钥派生（见 `src/core/bcrypt_pbkdf.cpp`） |
| Manrope、JetBrains Mono（通过 `@fontsource-variable`） | SIL OFL 1.1 | 界面字体 |
| [Lucide](https://lucide.dev) | ISC | 界面图标 |

## 运行时系统库

| 库 | 许可 | 用途 |
| --- | --- | --- |
| [libssh2](https://www.libssh2.org/) | BSD-3-Clause | SSH / SFTP / SCP / 跳板隧道 / 端口映射 |
| [OpenSSL](https://www.openssl.org/) | Apache-2.0 | 加密原语 |
| [SQLite](https://www.sqlite.org/) | Public Domain | 本地加密元数据与保险库数据库 |
| [libcurl](https://curl.se/libcurl/) | curl License | OpenAI 兼容大模型 HTTP 请求 |
| [OpenSSH](https://www.openssh.com/)（`ssh-keygen` / `sshd`） | BSD | 仅测试与互操作验证 |

## 说明

- 前端依赖许可声明在 `web/package-lock.json` 与各包元数据中。
- Keybox 本身基于 MIT License 发布，见 `LICENSE`。
- 新增或升级依赖时，请同步更新本页、`docs/third-party.md` 与中英文两个版本。

## 相关页面

- [快速开始](Getting-Started-zh-CN)
- [架构与目录结构](Architecture-zh-CN)
- [安全模型](Security-zh-CN)
- [已知限制](Limitations-zh-CN)
