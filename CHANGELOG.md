# Changelog

## 1.3.1 — 2026-12-30
- Fail-closed apply/restore and verification: exact content-bound approvals, path checks, explicit incomplete results, and recovery conflict checks.
- Private selectors are separated from display text; known sensitive identifiers are redacted or manual-only. Coverage gaps are surfaced rather than reported as clean. Reports remain private.
- Host observation and environment overrides require explicit `--live`; static inventory is the default. Recovery commands never collect live data.
- Existing directory backup hash compatibility retained; overlapping scopes and legacy ambiguous permission receipts require review.
- Independently tested on fictional fixtures on macOS and isolated Linux. Live incident workflows, Windows, and provider-side revocation are not qualified; use only synthetic fixtures for apply/restore.

## 1.3.0 — 2026-12-30
- P0 fixes (independent reviews): symlink quarantine/restore no longer chmods the target; CLI parser strict (`--flag=value`, unknown/missing values fail — missing `--only` never restores all); item ids stable + bound to exact file content (stale approval rejected); Codex whole-TOML item naming all servers, shared-backup selective restore refused; relative `--home`/`--project` round-trip; manifest/journal store no secret fragments (restore from verified backup).
- Coverage: live processes/docker/installed crontab collected by CLI (names only); Claude project-local settings + nested per-project MCP; Codex project config/skills/execpolicy; AWS SSO/CLI caches; Docker credential stores (detected-only); browser extension permissions + enabled state; indirect stores (Codex auth.json, Claude credentials, gh hosts, GCP ADC, apiKeyHelper, Keychain detected-only); env-override roots (CODEX_HOME/CLAUDE_CONFIG_DIR/XDG); side-channel backups/history. Empty Azure dir and npm `always-auth=false` no longer critical.
- Preventive hardening: baseline content fingerprints + portable locations + strict validation; changed grants gate CI/check at any risk; policy strict schema (typos fail closed), empty entry no longer suppresses review; report MD/HTML injection escaped; inputHashes no longer published.
- Codex per-server TOML strip (stdio + HTTP, quoted keys, unrelated config preserved; inline/ambiguous TOML whole-file). Acceptance tests: canary secrets raw/base64/url-encoded absent from manifest/journal/stdout/stderr/reports incl. forced failure; symlink sentinel; relative-path zero-write restore; stable IDs across PWD; concurrency lock.
- `verify` subcommand: post-quarantine proof (absent/stripped + backups intact, drift detected). Concurrency lock, private report files, packaging `prepack` build.


## 1.2.0 — 2026-12-30
- Preventive positioning: baseline snapshot (`scan --save-baseline`, 0600, overwrite needs `--force`), diff vs baseline (new/removed/changed grants, risk delta, hygiene score/trend), policy file (allow/deny categories, maxRisk, per-item owner/reviewBy/expires), review reminders, CI/pre-commit mode failing on new high-risk grants, hook-friendly `check` (exit 2 + JSON), scheduled-scan docs (read-only).
- Borrowed-idea equivalents in own code (docs/credits.md, licence-checked): static skill-content risk scan + toxic-flow combinations, transcript loaded-vs-fired usage evidence, AQ-00x recommendations, stale-mtime hints labelled as mtime-only evidence.
- P0 safety/redaction preserved; panic quarantine is now documented as the incident fallback.

## 1.1.0 — 2026-12-30
- Reports never include raw MCP commands/args, URL path/query/userinfo, or process/container command lines (names/host only), with secret-bearing leak tests.
- Selective JSON restore merges per key: never overwrites the whole file, never re-enables unselected items, preserves later edits, conflicts fail closed.
- Atomic private pre-action journal + receipt (0600 in 0700 dir) before any mutation; identity/hash re-verified before and after each action; permissions and symlinks preserved; partial outcomes explicit (manifest status + nonzero CLI exit).
- Docs: moved/stripped config is not a revoked grant and does not stop running processes.

## 1.0.0 — 2026-12-30
- Machine-wide access inventory + reversible quarantine, dry-run default, 40 tests.
