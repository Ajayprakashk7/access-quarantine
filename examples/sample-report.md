# Machine Access Report

Generated: 2026-12-30T06:32:06.691Z
Verdict: **CRITICAL-EXPOSURE**

Critical 13 · High 16 · Medium 9 · Low 1 · Hygiene score 5/100

| ID | Risk | Category | Agent | Name | Location | Action |
|---|---|---|---|---|---|---|
| ai-mcp-35973cef03a3 | high | ai-mcp | Claude Code | github | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.claude/settings.json | strip-json-keys |
| ai-mcp-7bb3cab15c58 | critical | ai-mcp | Claude Code | shell-pipe | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.claude/settings.json | strip-json-keys |
| ai-permission-17c13f34b5ed | critical | ai-permission | Claude Code | Bash(python:*) | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.claude/settings.json | strip-json-keys |
| ai-hook-86ccbe3108a0 | high | ai-hook | Claude Code | PreToolUse | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.claude/settings.json | strip-json-keys |
| ai-permission-c86062f4a18d | critical | ai-permission | Claude Code | bypassPermissions | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.claude/settings.json | strip-json-keys |
| ai-mcp-03bb2ee48b5b | medium | ai-mcp | Claude Code / MCP | proj | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/project/.mcp.json | strip-json-keys |
| ai-skill-ac0eb32003c7 | high | ai-skill | Claude Code | deploy-helper | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.claude/skills/deploy-helper | quarantine-dir |
| ai-plugin-8dfef30b5b9b | high | ai-plugin | Claude Code | metrics | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.claude/plugins/metrics | quarantine-dir |
| ai-mcp-9d763a33601c | high | ai-mcp | Codex | Codex MCP servers: db | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.codex/config.toml | quarantine-file |
| ai-permission-3e8f9ba95c8f | critical | ai-permission | Codex | approval/sandbox/network weakened (whole config.toml) | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.codex/config.toml | quarantine-file |
| ai-skill-4a54ad950b15 | high | ai-skill | Codex | codex-skill | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.agents/skills/codex-skill | quarantine-dir |
| ai-mcp-ac613aabff59 | high | ai-mcp | Cursor | remote | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.cursor/mcp.json | strip-json-keys |
| ai-mcp-fd2f492f5100 | medium | ai-mcp | Gemini CLI | search | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.gemini/settings.json | strip-json-keys |
| ai-mcp-a709d7c1cdd0 | medium | ai-mcp | VS Code | vs | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/project/.vscode/mcp.json | strip-json-keys |
| ai-mcp-6a1f786b9205 | medium | ai-mcp | Windsurf | files | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.codeium/windsurf/mcp_config.json | strip-json-keys |
| ai-mcp-3a697587df90 | medium | ai-mcp | Devin Desktop | devin-srv | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.config/devin/mcp_config.json | strip-json-keys |
| ai-mcp-00c32bc02dd6 | medium | ai-mcp | VS Code Copilot | cop | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.copilot/mcp-config.json | strip-json-keys |
| ai-hook-268a4362978c | high | ai-hook | Cursor | hooks.json | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.cursor/hooks.json | quarantine-file |
| ai-permission-7850cdcef08a | high | ai-permission | Cursor | cli-config.json | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.cursor/cli-config.json | quarantine-file |
| browser-extension-0ddd083d6d38 | medium | browser-extension | google-chrome | FakeExt (abcdefghijklmnop) | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.config/google-chrome/Default/Extensions/abcdefghijklmnop | quarantine-dir |
| browser-extension-8b59f2c0ec99 | high | browser-extension | Firefox | fake@example.invalid.xpi | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.mozilla/firefox/abc.default/extensions/fake@example.invalid.xpi | quarantine-file |
| ssh-authorized-a0a641827a40 | high | ssh-authorized | SSH | 1 authorized key(s) | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.ssh/authorized_keys | quarantine-file |
| ssh-host-d16047794305 | medium | ssh-host | SSH | prod-server | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.ssh/config | detected-only |
| ssh-key-48038a0b0885 | critical | ssh-key | SSH | id_ed25519 | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.ssh/id_ed25519 | quarantine-file |
| cloud-profile-a362f0ed8b25 | critical | cloud-profile | AWS | default, prod | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.aws/credentials | quarantine-file |
| cloud-profile-d8fce7c47743 | critical | cloud-profile | GCP | gcloud config | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.config/gcloud | quarantine-dir |
| cloud-profile-5388c14c3c4e | critical | cloud-profile | Azure | azure credentials (accessTokens.json) | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.azure | quarantine-dir |
| cloud-profile-d43a62914878 | critical | cloud-profile | Kubernetes | kubeconfig | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.kube/config | quarantine-file |
| git-credential-1b0734961058 | high | git-credential | Git | credential helper: manager | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.gitconfig | detected-only |
| git-credential-23fcdfe4c2d4 | critical | git-credential | Git | .git-credentials [redacted] store) | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.git-credentials | quarantine-file |
| registry-token-b64c6adc086f | critical | registry-token | npm | .npmrc | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.npmrc | quarantine-file |
| registry-token-21c9e3d17db3 | critical | registry-token | PyPI | .pypirc | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.pypirc | quarantine-file |
| registry-token-92d6754c39ea | critical | registry-token | Docker registry | .docker/config.json (1 registry auth(s)) | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.docker/config.json | quarantine-file |
| env-secret-718044587ccc | high | env-secret | Shell/dotfiles | .env | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.env | detected-only |
| scheduled-7e30749326c6 | high | scheduled | systemd user | agent-sync.service | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.config/systemd/user/agent-sync.service | quarantine-file |
| scheduled-86ffc9f4ffc2 | high | scheduled | cron | .crontab | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.crontab | quarantine-file |
| vpn-727832a11e77 | medium | vpn | OpenVPN | work.ovpn | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.config/openvpn/work.ovpn | quarantine-file |
| vpn-8f558bc5a666 | high | vpn | WireGuard | wg0.conf | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.config/wireguard/wg0.conf | quarantine-file |
| global-tool-ed3ff22060f6 | low | global-tool | pipx | some-tool | /home/hatch/workspace/goals/claude-ultra-and-chatgpt-pro-via-open-source/hidden_files/projects/access-quarantine/examples/fake-home/.local/pipx/venvs/some-tool | detected-only |

## Details

- **ai-mcp-35973cef03a3 github** (high) — MCP server via local command npx (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server. Credential names: GITHUB_TOKEN.
- **ai-mcp-7bb3cab15c58 shell-pipe** (critical) — MCP server via local command bash (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-permission-17c13f34b5ed Bash(python:*)** (critical) — Overbroad permission allowlist entry: equivalent to arbitrary code execution.
- **ai-hook-86ccbe3108a0 PreToolUse** (high) — Hooks run shell commands automatically on agent events.
- **ai-permission-c86062f4a18d bypassPermissions** (critical) — Permission prompts bypassed entirely.
- **ai-mcp-03bb2ee48b5b proj** (medium) — MCP server via local command proj-mcp (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-skill-ac0eb32003c7 deploy-helper** (high) — Skill: instructions + possible scripts the agent follows. Quarantine moves the directory.
- **ai-plugin-8dfef30b5b9b metrics** (high) — Plugin installed for the agent. Quarantine moves the directory.
- **ai-mcp-9d763a33601c Codex MCP servers: db** (high) — Whole config.toml quarantine/restore affects ALL 1 server(s): db. Per-server strip is not supported for TOML.
- **ai-permission-3e8f9ba95c8f approval/sandbox/network weakened (whole config.toml)** (critical) — Codex approval, sandbox or network restrictions weakened. Whole-file quarantine/restore also affects every MCP server in this file.
- **ai-skill-4a54ad950b15 codex-skill** (high) — Codex skill. Quarantine moves the directory.
- **ai-mcp-ac613aabff59 remote** (high) — MCP server via remote https://mcp.example.invalid/[redacted] (path/query/userinfo redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-mcp-fd2f492f5100 search** (medium) — MCP server via local command search-mcp (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-mcp-a709d7c1cdd0 vs** (medium) — MCP server via local command vs-mcp (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-mcp-6a1f786b9205 files** (medium) — MCP server via local command files-mcp (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-mcp-3a697587df90 devin-srv** (medium) — MCP server via local command x (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-mcp-00c32bc02dd6 cop** (medium) — MCP server via local command y (arguments redacted). Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.
- **ai-hook-268a4362978c hooks.json** (high) — Hook commands run automatically on agent events. Quarantine moves the file.
- **ai-permission-7850cdcef08a cli-config.json** (high) — Cursor permission allowlist with wildcard/unrestricted entries.
- **browser-extension-0ddd083d6d38 FakeExt (abcdefghijklmnop)** (medium) — Browser extension enabled state unknown; permissions unreadable. Quarantine moves it; browser must be closed.
- **browser-extension-8b59f2c0ec99 fake@example.invalid.xpi** (high) — Firefox extension enabled state unknown. Quarantine moves the file; browser must be closed.
- **ssh-authorized-a0a641827a40 1 authorized key(s)** (high) — Keys allowed to log in as you. Quarantine moves the file, disabling key login.
- **ssh-host-d16047794305 prod-server** (medium) — Configured SSH hosts (names only). Manual: Review hosts; quarantine the config manually if unrecognised.
- **ssh-key-48038a0b0885 id_ed25519** (critical) — SSH private key (contents never read into report). Quarantine moves it with restricted permissions; rotate/revoke on servers.
- **cloud-profile-a362f0ed8b25 default, prod** (critical) — AWS credentials file present (values never read into report). Quarantine moves it; rotate keys in IAM.
- **cloud-profile-d8fce7c47743 gcloud config** (critical) — Google Cloud CLI credentials/config. Quarantine moves the directory; revoke sessions in Google account.
- **cloud-profile-5388c14c3c4e azure credentials (accessTokens.json)** (critical) — Azure CLI credential files present. Quarantine moves the directory; revoke sessions in Entra ID.
- **cloud-profile-d43a62914878 kubeconfig** (critical) — Kubernetes cluster credentials. Quarantine moves it; rotate cluster credentials.
- **git-credential-1b0734961058 credential helper: manager** (high) — Git stores/retrieves credentials via this helper (OS keychain or plaintext store). Manual: Review stored credentials in the helper/keychain; rotate tokens on host.
- **git-credential-23fcdfe4c2d4 .git-credentials [redacted] store)** (critical) — Plaintext stored git credentials. Quarantine moves it; rotate every token inside via provider.
- **registry-token-b64c6adc086f .npmrc** (critical) — npm registry credential present (value never printed; always-auth/placeholder references are not flagged). Quarantine moves file; revoke token at registry.
- **registry-token-21c9e3d17db3 .pypirc** (critical) — PyPI password/token present (value never printed). Quarantine moves file; revoke token at PyPI.
- **registry-token-92d6754c39ea .docker/config.json (1 registry auth(s))** (critical) — Docker registry credentials present (values never printed). Quarantine moves file; revoke tokens at registries.
- **env-secret-718044587ccc .env** (high) — Secret-bearing variables referenced (names only, values never read into report). Credential names: DATABASE_PASSWORD, OPENAI_API_KEY. Manual: Rotate each named credential at its provider; then update the file.
- **scheduled-7e30749326c6 agent-sync.service** (high) — User service/timer: runs automatically. Quarantine moves the unit; run systemctl --user daemon-reload after.
- **scheduled-86ffc9f4ffc2 .crontab** (high) — Scheduled commands. Quarantine moves the file.
- **vpn-727832a11e77 work.ovpn** (medium) — VPN profile/config. Quarantine moves it.
- **vpn-8f558bc5a666 wg0.conf** (high) — WireGuard config may contain private keys (never printed). Quarantine moves it; rotate keys.
- **global-tool-ed3ff22060f6 some-tool** (low) — Globally installed tool. Review provenance. Manual: Uninstall via its package manager if unrecognised.

## Toxic flows (dangerous combinations)

- AQ-TF1 remote MCP endpoint coexists with local SSH/cloud/env credentials — a compromised server/tool description could ask the agent to read and send them.
- AQ-TF2 credential-bearing MCP plus overbroad shell allowlist — agent can run arbitrary commands with those credentials in reach.
- AQ-TF3 auto-running hooks plus browser extensions — two independent auto-execution surfaces with session access.
- AQ-TF4 scheduled tasks coexist with registry/git tokens — persistence plus publish/push capability.
- AQ-TF6 auto-running hooks coexist with SSH private keys.

## Recommendations

- AQ-001 Remove overbroad permission allowlists; allow narrow commands only.
- AQ-003 Review browser extension permissions; remove any you do not recognise.
- AQ-005 Set owner + reviewBy/expires in a policy file for every critical grant.
- AQ-006 Re-run diff on a schedule; treat every new/changed grant as a change to approve.

## Rotation checklist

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
