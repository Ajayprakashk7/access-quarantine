# Preventive access hygiene

The point is prevention: know what access your machine has, notice every
new grant, review by expiry — before an incident. `panic` quarantine is the
fallback, not the headline.

## Workflow

```bash
access-quarantine scan --save-baseline ~/.access-quarantine/baseline.json
access-quarantine diff --baseline ~/.access-quarantine/baseline.json   # weekly
access-quarantine review --policy policy.json --baseline ~/.access-quarantine/baseline.json
```

Updating the baseline accepts new grants into the known-good set, so it
requires `--force` and should only happen after reviewing the diff.

Actionable file and directory fingerprints are content-bound. A directory
change now includes nested file bytes, relative names and metadata, so an older
baseline with shallow directory fingerprints can report changed grants on its
first comparison. Review those changes before explicitly refreshing it. If an
actionable object changes or becomes unreadable between scan and comparison,
the operation fails closed and requires another scan. Detected-only observations
retain their best-effort scope; they do not establish complete file coverage.

## Policy file

```json
{
  "denyCategories": ["registry-token"],
  "maxRisk": "high",
  "reviewIntervalDays": 90,
  "items": {
    "id_ed25519": { "owner": "ajay", "reviewBy": "2027-03-01", "expires": "2027-06-01" },
    "ai-mcp:github": { "owner": "ajay", "reviewBy": "2027-02-01" }
  }
}
```

Item keys may be the full item key (`category|agent|name|location`),
`category:name`, or just the name. Expired grants are violations; overdue
reviews, unreviewed high/critical grants, stale-baseline and stale-mtime
hints are reminders. Mtime is evidence of last modification only — never
proof of non-use.

Omit `allowCategories` for no category restriction; an explicit empty list
allows no categories. Dates must be real calendar dates (`YYYY-MM-DD`, end
of day UTC) or timestamps with an explicit timezone. Invalid values and risk
levels are rejected, not silently treated as an absent limit.

## CI / pre-commit

Fail a build or commit when a new high-risk grant appears in a repo's agent
config (`.mcp.json`, `.claude/settings.json`, hooks):

```yaml
# .github/workflows/access.yml
name: access-hygiene
on: [pull_request]
jobs:
  access:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npx access-quarantine scan --project . --baseline baseline.json --policy policy.json --ci
```

Pre-commit (`.pre-commit-config.yaml` local hook or `.git/hooks/pre-commit`):

```bash
#!/bin/sh
access-quarantine scan --project . --baseline baseline.json --ci --fail-on-new high
```

Hook-friendly check for agent PreToolUse hooks (exit 2 + JSON block):

```bash
access-quarantine check --baseline ~/.access-quarantine/baseline.json --policy policy.json
```

## Scheduled read-only scans

cron (weekly diff, mail on change):

```cron
17 9 * * 1 access-quarantine diff --baseline ~/.access-quarantine/baseline.json --ci || echo "new access grants — review"
```

launchd: a `StartCalendarInterval` agent running the same `diff --ci`
command. systemd user timer:

```ini
# ~/.config/systemd/user/access-quarantine.service
[Service]
Type=oneshot
ExecStart=access-quarantine diff --baseline %h/.access-quarantine/baseline.json --ci
# ~/.config/systemd/user/access-quarantine.timer
[Timer]
OnCalendar=weekly
Persistent=true
[Install]
WantedBy=timers.target
```

Scheduled scans are read-only: they never quarantine, delete, or update the
baseline. A human reviews the diff and decides.

## Usage evidence

```bash
access-quarantine scan --transcripts ~/.claude/projects
```

Counts skill/MCP/plugin name mentions in transcript files you point at.
Content is never stored or printed. Never-mentioned items are removal
candidates only — rare/seasonal use will not show in a short window.
