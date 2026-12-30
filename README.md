# access-quarantine

![access-quarantine](assets/readme-banner.png)

**Preventive access hygiene for your whole machine.** People now install skills, tools, plugins and MCP connections on an AI's say-so, handing over credentials without limits — and nobody can answer "what access does this machine actually have?" access-quarantine inventories every access grant (AI agents, MCP servers, skills, plugins, hooks, permission allowlists, browser extensions, SSH keys, cloud credentials, registry tokens, scheduled tasks, VPN profiles), baselines it, and warns on every new grant — before an incident, while you still control it.

## Preventive workflow (the headline)

```bash
access-quarantine scan --save-baseline baseline.json   # record today's grants + hygiene score
access-quarantine diff --baseline baseline.json        # new / removed / changed grants, score trend
access-quarantine review --policy policy.json          # deny categories, max risk, owner + review/expiry dates
access-quarantine scan --baseline baseline.json --ci   # CI/pre-commit: fail on new high-risk grants
access-quarantine check --baseline baseline.json       # agent hook: exit 2 + JSON block decision
access-quarantine scan --transcripts ~/.claude/projects # loaded-vs-fired usage evidence
```

Scheduled read-only diffs (cron/launchd/systemd), policy format, CI and
pre-commit examples: [docs/preventive.md](docs/preventive.md). Updating a
baseline accepts new grants, so it needs explicit `--force` after diff review.

## Collection scope

CLI inventory is static by default (--no-live): only the nominated roots are
inspected, not host process/container/cron listings or ambient environment
overrides. Explicitly opt into those additional host observations with
scan --live (or another inventory/planning command with --live); names only,
not command lines. Docker collection is constrained to an explicitly local
transport rather than an ambient remote context. status, verify and
restore never collect live data. Fixture tests always use --no-live and
isolated environment variables.

## Incident fallback

If something does go wrong, `panic` reversibly quarantines local access paths
(dry-run by default) and `restore` puts them back item by item.

## Safety invariants

- **Dry-run by default.** `panic` changes nothing until `--apply --all` or `--apply --only <id>`.
- **Never deletes.** Quarantine moves files/dirs or strips config keys, keeping timestamped backups + manifest + audit log with SHA-256 hashes.
- **Reversible.** `restore <manifest-id> [--only <id>]` puts everything back, hash-verified, refusing to overwrite.
- **Secret values are never printed, logged, or stored in manifest/journal** — credential names and locations only; restore re-extracts fragments from the hash-verified private backup.
- **Content-bound item ids.** Selecting an id approves that exact item in that exact file content; if config changed since your scan, the stale id is rejected.
- **Fail-closed CLI.** Unknown/missing flag values error out — a missing `--only` value can never mean "restore all".
- **No network. No process killing** (running agents/containers are listed, detected-only).
- **Honest limits:** moved or stripped config is **not** a revoked grant and does **not** stop already-running processes/containers. It cannot revoke provider keys for you; the report includes a rotation checklist, and running agents must be stopped separately.

## Quickstart (60 seconds)

```bash
git clone https://github.com/Ajayprakashk7/access-quarantine && cd access-quarantine
npm install && npm run build
node dist/cli.js scan                       # inventory + risk report (read-only)
node dist/cli.js panic                      # dry-run: what would be quarantined
node dist/cli.js panic --apply --all        # quarantine everything quarantinable
node dist/cli.js status                     # manifests
node dist/cli.js restore <manifest-id>      # put it all back
node dist/cli.js verify <manifest-id>        # post-quarantine proof
node dist/cli.js restore <manifest-id> --only <id-from-scan>   # or one item (ids are content-bound)
```

npm package not yet published — clone-and-run for now.

## Sample (fictional fixture, `npm run example`)

```
Verdict: CRITICAL-EXPOSURE
Critical 13 · High 16 · Medium 9 · Low 1
ai-mcp-<hash>        critical  shell-pipe MCP (curl | bash)
ai-permission-<hash> critical  Bash(python:*) allowlist
ssh-key-<hash>       critical  id_ed25519
cloud-profile-<hash> critical  AWS default, prod
```

Full sample: [examples/sample-report.md](examples/sample-report.md) (JSON/MD/HTML).

## Coverage

| Category | Inventory | Quarantine |
|---|---|---|
| AI MCP (Claude Code/Desktop, Codex, Cursor, Gemini, VS Code, Windsurf) | ✅ | strip from config / move config |
| Skills, plugins, hooks, overbroad allowlists | ✅ | move dir / strip keys |
| Browser extensions (Chrome/Edge/Firefox) | ✅ | move (close browser first) |
| SSH keys, authorized_keys, hosts | ✅ | move keys; hosts detected-only |
| Cloud (AWS/GCP/Azure/kubeconfig) | ✅ names only | move credentials |
| Git helpers, .git-credentials, npm/PyPI/Docker tokens | ✅ | move token files; helper detected-only |
| Env/dotfile secrets | ✅ names only | detected-only + rotation checklist |
| systemd user units, launchd, cron | ✅ | move unit/plist |
| VPN (OpenVPN/WireGuard) | ✅ | move profiles |
| Docker containers, running agents, global tools | ✅ | detected-only (manual stop) |

## Why not existing tools?

Honest comparison (checked 2026-12-30):

| Tool | What it does well | What it does not do |
|---|---|---|
| Snyk Agent Scan | Deep MCP/skill threat analysis (prompt injection, tool poisoning, toxic flows), auto-discovery, MDM fleet mode | Requires Snyk API token + cloud analysis; connects to/executes MCP servers to inspect them; cannot disable/quarantine anything; AI-agent scope only |
| mcpup | Manages/syncs MCP server definitions across 13 clients from one canonical config, with backups/rollback/drift checks | Configuration management, not security inventory: no whole-machine access report, no credential/extension/scheduled-task coverage, no preventive baseline/policy gate |
| SkillRadar | Offline skill audit: context budget, trigger collisions, OWASP AST10 static checks | Skills only; no MCP/credential/browser/scheduled inventory, no quarantine/restore, no baseline diff |
| MCP firewalls/sandboxes | Govern/contain agents launched through them | Blind to everything already installed outside them |
| Process kill switches | Stop running agents | Leave rogue MCP servers, skills, allowlists and credentials in place |

access-quarantine is the offline, no-token, never-executes-scanned-code combination: **whole-machine preventive inventory + content-bound baseline diff/policy + reversible quarantine with post-quarantine proof**. It is shallower than Snyk on MCP threat semantics — use both if you need depth. Borrowed ideas and licence checks: [docs/credits.md](docs/credits.md).

## Incident runbook

See [docs/enterprise-runbook.md](docs/enterprise-runbook.md): scan, panic --apply, verify, rotate from checklist, restore one-by-one. This reduces the local config surface; it is **not isolation** and not a substitute for EDR, MDM, or provider-side revocation.


## Supported-path matrix (honest coverage)

| Surface | Linux | macOS | Windows | Action |
|---|---|---|---|---|
| Claude Code/Desktop, Cursor, Gemini, VS Code, Windsurf/Devin MCP | ✅ | ✅ | ✅ (paths implemented, fixture-tested) | strip keys |
| Codex config.toml (stdio + HTTP, quoted keys) | ✅ | ✅ | ✅ | per-server TOML strip |
| Skills/plugins/hooks/allowlists | ✅ | ✅ | partial | move/strip |
| Browser extensions (Chrome/Edge/Firefox) | ✅ | ✅ | ✅ | move (close browser) |
| SSH/cloud/registry/git credentials | ✅ | ✅ | partial | move / detected-only helpers |
| systemd user / launchd / Windows Startup / cron | ✅ | launchd | Startup | move / detected-only system cron |
| Live processes/containers/crontab (CLI) | ✅ | ✅ | partial | detected-only, never killed |
| Keychain / credential helpers | detected-only | detected-only | detected-only | manual |

Windows/macOS paths are implemented and fixture-tested on Linux CI; they are not yet validated on real Windows/macOS machines. A CLEAN verdict means "nothing found in scanned locations", never "machine is safe".

## Development

```bash
npm test   # 92 tests, fixture fake-home, panic/restore round-trip
```

MIT. Fictional fixtures only; never run `--apply` on a machine you do not own.

## Safety model

- Reports contain names only: no secret values, no MCP command arguments, no URL path/query/userinfo, no process/container command lines.
- Before any mutation, an atomic private journal (0600, inside a 0700 quarantine directory) records planned items, hashes, identities and permissions; a receipt updates it after each item. Identity/hash are re-verified immediately before and after every action; anything changed or unverifiable fails closed and is reported as an explicit partial outcome (nonzero exit).
- Selective JSON restore merges only the selected key back into the current file: unselected items stay stripped, later edits are preserved, and conflicts refuse rather than overwrite.
- Quarantine is local configuration only. It does not revoke provider-side grants/credentials and does not stop running processes — rotate credentials and stop agents separately.
