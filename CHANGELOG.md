# Changelog

## 1.1.0 — 2026-12-30
- Reports never include raw MCP commands/args, URL path/query/userinfo, or process/container command lines (names/host only), with secret-bearing leak tests.
- Selective JSON restore merges per key: never overwrites the whole file, never re-enables unselected items, preserves later edits, conflicts fail closed.
- Atomic private pre-action journal + receipt (0600 in 0700 dir) before any mutation; identity/hash re-verified before and after each action; permissions and symlinks preserved; partial outcomes explicit (manifest status + nonzero CLI exit).
- Docs: moved/stripped config is not a revoked grant and does not stop running processes.

## 1.0.0 — 2026-12-30
- Machine-wide access inventory + reversible quarantine, dry-run default, 40 tests.
