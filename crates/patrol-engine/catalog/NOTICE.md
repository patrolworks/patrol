# Third-party notice — embedded Patrol plugin catalog

The embedded catalog in `crates/patrol-engine/catalog/plugins/` is copied as data from the public
repository `patrolworks/patrol` (branch `archive/ts-pre-rust`, commit
`58e56cc504e5e082cbf4a0606185dfda731a1f7e`), paths
`plugins/patrol-{analyst,architect,architecture-reviewer,code-reviewer,developer,scout,spec-reviewer}`.

- Source archive: 7 plugins, 32 regular files (mode `100644`), 36,992 bytes, 7 manifests, 7 agents,
  18 `SKILL.md` files, 10 unique themes.
- License: MIT — `Copyright (c) 2026 Patrol Works`; see the verbatim `LICENSE` file in this
  directory.
- Provenance manifest: `provenance.json` (source repo/branch/commit, per-file paths/SHA-256/sizes,
  archive tree digest `83480092e45d563701b02cf238cf56644ec5deb853f97b032c12636a8c164401`, SHA-256
  over sorted `<file_sha256>  <archive_path>\n` lines).
- Rubric copies: `rubrics/r2.0a1-{spec,plan,build}.rubric.yaml` copied byte-identically from the
  frozen `conformance/kernel/fixtures/` files in this repository (`patrol.rubric.v1`), with their
  raw SHA-256 values recorded in `provenance.json`.

The catalog is embedded with `include_str!` only. It is data, never executed or loaded from
runtime configuration; no hooks, commands, executables, symlinks, paths, e-mail or personal handles
are included.
