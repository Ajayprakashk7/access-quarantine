# Threat model

Attacker gains code execution via malicious skill/plugin/MCP server/browser extension, or a user over-grants access. Assets: credentials, SSH/cloud access, browser sessions, persistence (hooks/cron/systemd/launchd).

access-quarantine assumes the local user running it is trusted and the machine is not fully root-compromised. It inventories known access surfaces, quarantines reversibly, and produces evidence. It does not: revoke provider-side keys, kill processes, inspect secret values, detect unknown persistence, or replace EDR/forensics. Quarantine directory is mode 0700, backups 0600. Restore verifies hashes and refuses overwrites.

Moved/stripped config != revoked grant and != stopped process: provider-side credentials remain valid until rotated/revoked, and already-running agents/containers keep running until stopped separately. Reports carry names/hosts only — never command arguments, URL query/userinfo, or process command lines.
