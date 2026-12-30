# access-quarantine

![access-quarantine](assets/readme-banner.png)

**The machine access kill switch.** One command inventories every access grant on a machine — AI agents, MCP servers, skills, plugins, hooks, permission allowlists, browser extensions, SSH keys, cloud credentials, registry tokens, scheduled tasks, VPN profiles — and can reversibly quarantine all of it, or one item at a time.

People now install skills, tools, plugins and MCP connections on an AI's say-so, handing over credentials without limits. When that goes wrong — a malicious skill, a compromised MCP server, an enterprise laptop incident — nobody can answer "what access does this machine actually have?" access-quarantine answers it, quarantines the local access paths reversibly, and lets you restore item by item.

## Safety invariants

- **Dry-run by default.** `panic` changes nothing until `--apply --all` or `--apply --only <id>`.
- **Never deletes.** Quarantine moves files/dirs or strips config keys, keeping timestamped backups + manifest + audit log with SHA-256 hashes.
- **Reversible.** `restore <manifest-id> [--only <id>]` puts everything back, hash-verified, refusing to overwrite.
- **Secret values are never printed or logged** — credential names and locations only.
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
node dist/cli.js restore <manifest-id> --only ssh-key-19   # or one item
```

npm package not yet published — clone-and-run for now.

## Sample (fictional fixture, `npm run example`)

```
Verdict: CRITICAL-EXPOSURE
Critical 13 · High 17 · Medium 8 · Low 1
ai-mcp-2        critical  shell-pipe MCP (curl | bash)
ai-permission-3 critical  Bash(python:*) allowlist
ssh-key-19      critical  id_ed25519
cloud-profile-20 critical AWS default, prod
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

MCP firewalls govern servers pre-wrapped through them. Sandboxes only contain agents launched inside them. Scanners (Snyk Agent Scan) inventory MCP/skills but upload to a vendor and cannot disable anything. Process kill switches stop agents but leave rogue MCP servers, skills, allowlists and credentials in place. access-quarantine is the offline, cross-agent + whole-machine **inventory + reversible quarantine + enterprise report** combination. See [docs/threat-model.md](docs/threat-model.md).

## Enterprise incident runbook

See [docs/enterprise-runbook.md](docs/enterprise-runbook.md): isolate, scan, panic --apply, rotate from checklist, restore one-by-one.

## Development

```bash
npm test   # 43 tests, fixture fake-home, panic/restore round-trip
```

MIT. Fictional fixtures only; never run `--apply` on a machine you do not own.

## Safety model

- Reports contain names only: no secret values, no MCP command arguments, no URL path/query/userinfo, no process/container command lines.
- Before any mutation, an atomic private journal (0600, inside a 0700 quarantine directory) records planned items, hashes, identities and permissions; a receipt updates it after each item. Identity/hash are re-verified immediately before and after every action; anything changed or unverifiable fails closed and is reported as an explicit partial outcome (nonzero exit).
- Selective JSON restore merges only the selected key back into the current file: unselected items stay stripped, later edits are preserved, and conflicts refuse rather than overwrite.
- Quarantine is local configuration only. It does not revoke provider-side grants/credentials and does not stop running processes — rotate credentials and stop agents separately.
