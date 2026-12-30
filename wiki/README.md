# Keybox Wiki Source

This directory contains GitHub Wiki-ready pages in English (canonical page names) and Simplified Chinese (`-zh-CN` suffix), plus `_Sidebar.md` and `_Footer.md`.

This `README.md` is repository documentation for maintaining the wiki source and is not intended to become a wiki page itself.

## Publishing to GitHub Wiki

1. Enable the repository Wiki on GitHub.
2. Clone the wiki repository: `git clone https://github.com/<owner>/<repo>.wiki.git`.
3. Copy every Markdown file from this directory except `README.md`, plus the `images/` directory, into the wiki repository root.
4. Commit and push the wiki repository.

Internal links use GitHub Wiki page-name links (for example `[Security](Security)` and `[安全模型](Security-zh-CN)`), so they work directly on GitHub Wiki. Detailed reference documentation stays in the main repository under `docs/` (English) and `docs/zh-CN/` (Simplified Chinese).

When updating user-facing behavior, keep the wiki pages and both language versions in sync with `docs/` and `docs/zh-CN/`.

Illustrated pages reference the SVG infographics and PNG UI screenshots via `https://raw.githubusercontent.com/wiki/<owner>/<repo>/images/...`, which resolves once the `images/` directory is pushed to the wiki repository.
