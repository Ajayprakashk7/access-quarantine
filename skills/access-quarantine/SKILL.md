---
name: access-quarantine
description: Inventory and reversibly quarantine machine access grants (AI agents, MCP, SSH, cloud, browser extensions). Dry-run first, never print secret values.
---

Run `access-quarantine scan` for inventory, `panic` for dry-run plan. Only use `--apply` with explicit user confirmation. Restore per item with `restore <manifest-id> --only <id>`.
