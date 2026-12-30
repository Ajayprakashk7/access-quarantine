---
name: access-quarantine
description: Preventive machine-access hygiene — inventory access grants (AI agents, MCP, SSH, cloud, browser extensions), baseline/diff new grants, policy review, reversible quarantine fallback. Never print secret values.
---

Run `access-quarantine scan` for inventory. Preventive loop: `scan --save-baseline baseline.json`, then scheduled `diff --baseline baseline.json` and `review --policy policy.json`. Never overwrite a baseline without user reviewing the diff (`--force`). `panic` is dry-run; only use `--apply` with explicit user confirmation. Restore per item with `restore <manifest-id> --only <id>`.
