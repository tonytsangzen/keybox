**English** | [简体中文](zh-CN/third-party.md)

# Third-Party Components and Licenses

- [nlohmann/json](https://github.com/nlohmann/json) — MIT
- [cpp-httplib](https://github.com/yhirose/cpp-httplib) — MIT
- [webview/webview](https://github.com/webview/webview) — MIT
- [libssh2](https://www.libssh2.org/) — BSD-3-Clause (SSH / SFTP / SCP stack, linked as a system library)
- [xterm.js](https://xtermjs.org/) (`@xterm/xterm`, `@xterm/addon-fit`, `@xterm/addon-web-links`) — MIT (terminal rendering)
- OpenBSD `bcrypt_pbkdf` and Blowfish implementation — ISC / BSD 3-Clause (see header of `src/core/bcrypt_pbkdf.cpp`)
- UI fonts Manrope, JetBrains Mono (bundled via `@fontsource-variable`) — SIL OFL 1.1; icons [Lucide](https://lucide.dev) — ISC

## System Libraries Linked at Runtime

- [OpenSSL](https://www.openssl.org/) — Apache-2.0 (cryptographic primitives)
- [SQLite](https://www.sqlite.org/) — Public Domain (local database)
- [libcurl](https://curl.se/libcurl/) — curl License (LLM HTTP requests)
- [OpenSSH](https://www.openssh.com/) (`ssh-keygen` / `sshd`) — BSD (tests and interoperability verification only)

Third-party headers and full license texts live in the repository's `third_party/` directory.
