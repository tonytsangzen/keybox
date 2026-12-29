[English](../third-party.md) | **简体中文**

# 第三方组件与许可

- [nlohmann/json](https://github.com/nlohmann/json) — MIT
- [cpp-httplib](https://github.com/yhirose/cpp-httplib) — MIT
- [webview/webview](https://github.com/webview/webview) — MIT
- [libssh2](https://www.libssh2.org/) — BSD-3-Clause（SSH / SFTP / SCP 协议栈，系统库链接）
- [xterm.js](https://xtermjs.org/)（`@xterm/xterm`、`@xterm/addon-fit`、`@xterm/addon-web-links`）— MIT（终端渲染）
- OpenBSD `bcrypt_pbkdf` 与 Blowfish 实现 — ISC / BSD 3-Clause（见 `src/core/bcrypt_pbkdf.cpp` 文件头）
- 界面字体 Manrope、JetBrains Mono（通过 `@fontsource-variable` 打包）— SIL OFL 1.1；图标 [Lucide](https://lucide.dev) — ISC

## 运行时链接的系统库

- [OpenSSL](https://www.openssl.org/) — Apache-2.0（加密原语）
- [SQLite](https://www.sqlite.org/) — Public Domain（本地数据库）
- [libcurl](https://curl.se/libcurl/) — curl License（大模型 HTTP 请求）
- [OpenSSH](https://www.openssh.com/)（`ssh-keygen` / `sshd`）— BSD（仅测试与互操作验证）

第三方头文件与许可证全文位于仓库 `third_party/` 目录。
