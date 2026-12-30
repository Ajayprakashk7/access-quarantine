# Machine Access Report

Generated: 2026-12-30T05:55:51.591Z
Verdict: **CRITICAL-EXPOSURE**

Critical 13 · High 17 · Medium 8 · Low 1

| ID | Risk | Category | Agent | Name | Location | Action |
|---|---|---|---|---|---|---|
| ai-mcp-1 | high | ai-mcp | Claude Code | github | examples/fake-home/.claude/settings.json | strip-json-keys |
| ai-mcp-2 | critical | ai-mcp | Claude Code | shell-pipe | examples/fake-home/.claude/settings.json | strip-json-keys |
| ai-permission-3 | critical | ai-permission | Claude Code | Bash(python:*) | examples/fake-home/.claude/settings.json | strip-json-keys |
| ai-hook-4 | high | ai-hook | Claude Code | PreToolUse | examples/fake-home/.claude/settings.json | strip-json-keys |
| ai-permission-5 | critical | ai-permission | Claude Code | bypassPermissions | examples/fake-home/.claude/settings.json | strip-json-keys |
| ai-mcp-6 | medium | ai-mcp | Claude Code / MCP | proj | examples/fake-home/project/.mcp.json | strip-json-keys |
| ai-skill-7 | high | ai-skill | Claude Code | deploy-helper | examples/fake-home/.claude/skills/deploy-helper | quarantine-dir |
| ai-plugin-8 | high | ai-plugin | Claude Code | metrics | examples/fake-home/.claude/plugins/metrics | quarantine-dir |
| ai-mcp-9 | high | ai-mcp | Codex | db | examples/fake-home/.codex/config.toml | quarantine-file |
| ai-permission-10 | critical | ai-permission | Codex | approval/sandbox weakened | examples/fake-home/.codex/config.toml | quarantine-file |
| ai-skill-11 | high | ai-skill | Codex | codex-skill | examples/fake-home/.agents/skills/codex-skill | quarantine-dir |
| ai-mcp-12 | high | ai-mcp | Cursor | remote | examples/fake-home/.cursor/mcp.json | strip-json-keys |
| ai-mcp-13 | medium | ai-mcp | Gemini CLI | search | examples/fake-home/.gemini/settings.json | strip-json-keys |
| ai-mcp-14 | medium | ai-mcp | VS Code | vs | examples/fake-home/project/.vscode/mcp.json | strip-json-keys |
| ai-mcp-15 | medium | ai-mcp | Windsurf | files | examples/fake-home/.codeium/windsurf/mcp_config.json | strip-json-keys |
| ai-mcp-16 | medium | ai-mcp | Devin Desktop | devin-srv | examples/fake-home/.config/devin/mcp_config.json | strip-json-keys |
| ai-mcp-17 | medium | ai-mcp | VS Code Copilot | cop | examples/fake-home/.copilot/mcp-config.json | strip-json-keys |
| ai-hook-18 | high | ai-hook | Cursor | hooks.json | examples/fake-home/.cursor/hooks.json | quarantine-file |
| ai-permission-19 | high | ai-permission | Cursor | cli-config.json | examples/fake-home/.cursor/cli-config.json | quarantine-file |
| browser-extension-20 | high | browser-extension | google-chrome | abcdefghijklmnop | examples/fake-home/.config/google-chrome/Default/Extensions/abcdefghijklmnop | quarantine-dir |
| browser-extension-21 | high | browser-extension | Firefox | fake@example.invalid.xpi | examples/fake-home/.mozilla/firefox/abc.default/extensions/fake@example.invalid.xpi | quarantine-file |
| ssh-authorized-22 | high | ssh-authorized | SSH | 1 authorized key(s) | examples/fake-home/.ssh/authorized_keys | quarantine-file |
| ssh-host-23 | medium | ssh-host | SSH | prod-server | examples/fake-home/.ssh/config | detected-only |
| ssh-key-24 | critical | ssh-key | SSH | id_ed25519 | examples/fake-home/.ssh/id_ed25519 | quarantine-file |
| cloud-profile-25 | critical | cloud-profile | AWS | default, prod | examples/fake-home/.aws/credentials | quarantine-file |
| cloud-profile-26 | critical | cloud-profile | GCP | gcloud config | examples/fake-home/.config/gcloud | quarantine-dir |
| cloud-profile-27 | critical | cloud-profile | Azure | azure config | examples/fake-home/.azure | quarantine-dir |
| cloud-profile-28 | critical | cloud-profile | Kubernetes | kubeconfig | examples/fake-home/.kube/config | quarantine-file |
| git-credential-29 | high | git-credential | Git | credential helper configured | examples/fake-home/.gitconfig | detected-only |
| git-credential-30 | critical | git-credential | Git | .git-credentials [redacted] store) | examples/fake-home/.git-credentials | quarantine-file |
| registry-token-31 | critical | registry-token | npm | .npmrc | examples/fake-home/.npmrc | quarantine-file |
| registry-token-32 | critical | registry-token | PyPI | .pypirc | examples/fake-home/.pypirc | quarantine-file |
| registry-token-33 | critical | registry-token | Docker registry | .docker/config.json | examples/fake-home/.docker/config.json | quarantine-file |
| env-secret-34 | high | env-secret | Shell/dotfiles | .env | examples/fake-home/.env | detected-only |
| scheduled-35 | high | scheduled | systemd user | agent-sync.service | examples/fake-home/.config/systemd/user/agent-sync.service | quarantine-file |
| scheduled-36 | high | scheduled | cron | .crontab | examples/fake-home/.crontab | quarantine-file |
| vpn-37 | medium | vpn | OpenVPN | work.ovpn | examples/fake-home/.config/openvpn/work.ovpn | quarantine-file |
| vpn-38 | high | vpn | WireGuard | wg0.conf | examples/fake-home/.config/wireguard/wg0.conf | quarantine-file |
| global-tool-39 | low | global-tool | pipx | some-tool | examples/fake-home/.local/pipx/venvs/some-tool | detected-only |

## Details

- **ai-mcp-1 github** (high) — MCP server via local command npx (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server. Credential names: GITHUB_TOKEN.
- **ai-mcp-2 shell-pipe** (critical) — MCP server via local command bash (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-permission-3 Bash(python:*)** (critical) — Overbroad permission allowlist entry: equivalent to arbitrary code execution.
- **ai-hook-4 PreToolUse** (high) — Hooks run shell commands automatically on agent events.
- **ai-permission-5 bypassPermissions** (critical) — Permission prompts bypassed entirely.
- **ai-mcp-6 proj** (medium) — MCP server via local command proj-mcp (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-skill-7 deploy-helper** (high) — Skill: instructions + possible scripts the agent follows. Quarantine moves the directory.
- **ai-plugin-8 metrics** (high) — Plugin installed for the agent. Quarantine moves the directory.
- **ai-mcp-9 db** (high) — Codex MCP server. Quarantine moves the whole config.toml (restore puts it back). Credential names: API_KEY.
- **ai-permission-10 approval/sandbox weakened** (critical) — Codex approval or sandbox restrictions disabled in config.
- **ai-skill-11 codex-skill** (high) — Codex skill. Quarantine moves the directory.
- **ai-mcp-12 remote** (high) — MCP server via remote https://mcp.example.invalid/[redacted] (path/query/userinfo redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-mcp-13 search** (medium) — MCP server via local command search-mcp (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-mcp-14 vs** (medium) — MCP server via local command vs-mcp (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-mcp-15 files** (medium) — MCP server via local command files-mcp (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-mcp-16 devin-srv** (medium) — MCP server via local command x (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-mcp-17 cop** (medium) — MCP server via local command y (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-hook-18 hooks.json** (high) — Hook commands run automatically on agent events. Quarantine moves the file.
- **ai-permission-19 cli-config.json** (high) — Cursor permission allowlist with wildcard/unrestricted entries.
- **browser-extension-20 abcdefghijklmnop** (high) — Browser extension: can read/modify pages and sessions. Quarantine moves it; browser must be closed.
- **browser-extension-21 fake@example.invalid.xpi** (high) — Firefox extension. Quarantine moves the file; browser must be closed.
- **ssh-authorized-22 1 authorized key(s)** (high) — Keys allowed to log in as you. Quarantine moves the file, disabling key login.
- **ssh-host-23 prod-server** (medium) — Configured SSH hosts (names only). Manual: Review hosts; quarantine the config manually if unrecognised.
- **ssh-key-24 id_ed25519** (critical) — SSH private key (contents never read into report). Quarantine moves it with restricted permissions; rotate/revoke on servers.
- **cloud-profile-25 default, prod** (critical) — AWS credentials file present (values never read into report). Quarantine moves it; rotate keys in IAM.
- **cloud-profile-26 gcloud config** (critical) — Google Cloud CLI credentials/config. Quarantine moves the directory; revoke sessions in Google account.
- **cloud-profile-27 azure config** (critical) — Azure CLI credentials/config. Quarantine moves the directory; revoke sessions in Entra ID.
- **cloud-profile-28 kubeconfig** (critical) — Kubernetes cluster credentials. Quarantine moves it; rotate cluster credentials.
- **git-credential-29 credential helper configured** (high) — Git may store/retrieve credentials via helper. Manual: Run: git credential-manager erase / review helper; rotate tokens on host.
- **git-credential-30 .git-credentials [redacted] store)** (critical) — Plaintext stored git credentials. Quarantine moves it; rotate every token inside via provider.
- **registry-token-31 .npmrc** (critical) — npm registry credential present (value never printed). Quarantine moves file; revoke token at registry.
- **registry-token-32 .pypirc** (critical) — PyPI registry credential present (value never printed). Quarantine moves file; revoke token at registry.
- **registry-token-33 .docker/config.json** (critical) — Docker registry registry credential present (value never printed). Quarantine moves file; revoke token at registry.
- **env-secret-34 .env** (high) — Secret-bearing variables referenced (names only, values never read into report). Credential names: DATABASE_PASSWORD, OPENAI_API_KEY. Manual: Rotate each named credential at its provider; then update the file.
- **scheduled-35 agent-sync.service** (high) — User service/timer: runs automatically. Quarantine moves the unit; run systemctl --user daemon-reload after.
- **scheduled-36 .crontab** (high) — Scheduled commands. Quarantine moves the file.
- **vpn-37 work.ovpn** (medium) — VPN profile/config. Quarantine moves it.
- **vpn-38 wg0.conf** (high) — WireGuard config may contain private keys (never printed). Quarantine moves it; rotate keys.
- **global-tool-39 some-tool** (low) — Globally installed tool. Review provenance. Manual: Uninstall via its package manager if unrecognised.

## Rotation checklist

- [ ] Rotate/revoke credential API_KEY at its provider (value was never printed).
- [ ] Rotate/revoke credential DATABASE_PASSWORD at its provider (value was never printed).
- [ ] Rotate/revoke credential GITHUB_TOKEN at its provider (value was never printed).
- [ ] Rotate/revoke credential OPENAI_API_KEY at its provider (value was never printed).
- [ ] Remove quarantined SSH public keys from servers' authorized_keys and issue fresh keys.
- [ ] Revoke cloud CLI sessions/tokens (AWS IAM, Google account, Entra ID) and re-login with MFA.
- [ ] Revoke npm/PyPI/Docker registry tokens and issue scoped replacements.
- [ ] Review browser extension permissions; change passwords for sessions extensions could read.
- [ ] Re-enable items one by one with restore --only <id>, verifying each is recognised and needed.

Secret values, command arguments and URL query/userinfo are never printed in this report.

> Quarantine moves or strips local configuration only. It does NOT revoke provider-side grants or credentials, and does NOT stop already-running processes or containers. Rotate/revoke credentials at each provider and stop running processes separately.
