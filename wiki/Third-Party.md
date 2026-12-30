**English** | [简体中文](Third-Party-zh-CN)

# Third-Party Components and Licenses

Full license texts and headers live in the repository's `third_party/` directory. Reference: `docs/third-party.md`.

## Bundled Components

| Component | License | Purpose |
| --- | --- | --- |
| [nlohmann/json](https://github.com/nlohmann/json) | MIT | JSON parsing and serialization |
| [cpp-httplib](https://github.com/yhirose/cpp-httplib) | MIT | Embedded HTTP server and client |
| [webview/webview](https://github.com/webview/webview) | MIT | Native desktop WebView shell (WKWebView / WebView2 / WebKitGTK) |
| [xterm.js](https://xtermjs.org/) (`@xterm/xterm`, `@xterm/addon-fit`, `@xterm/addon-web-links`) | MIT | Built-in terminal rendering |
| OpenBSD `bcrypt_pbkdf` and Blowfish implementation | ISC / BSD-3-Clause | OpenSSH-compatible passphrase key derivation (see `src/core/bcrypt_pbkdf.cpp`) |
| Manrope, JetBrains Mono (via `@fontsource-variable`) | SIL OFL 1.1 | UI fonts |
| [Lucide](https://lucide.dev) | ISC | UI icons |

## Runtime System Libraries

| Library | License | Purpose |
| --- | --- | --- |
| [libssh2](https://www.libssh2.org/) | BSD-3-Clause | SSH / SFTP / SCP / jump tunnels / port forwarding |
| [OpenSSL](https://www.openssl.org/) | Apache-2.0 | Cryptographic primitives |
| [SQLite](https://www.sqlite.org/) | Public Domain | Local encrypted metadata and vault database |
| [libcurl](https://curl.se/libcurl/) | curl License | OpenAI-compatible LLM HTTP requests |
| [OpenSSH](https://www.openssh.com/) (`ssh-keygen` / `sshd`) | BSD | Tests and interoperability verification only |

## Notes

- Frontend dependency licenses are declared in `web/package-lock.json` and package metadata.
- Keybox itself is released under the MIT License; see `LICENSE`.
- When adding or upgrading a dependency, update this page, `docs/third-party.md`, and both Chinese versions.

## Related Pages

- [Getting Started](Getting-Started)
- [Architecture](Architecture)
- [Security](Security)
- [Limitations](Limitations)
