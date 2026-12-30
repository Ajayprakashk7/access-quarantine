# Threat model

Attacker gains code execution via malicious skill/plugin/MCP server/browser extension, or a user over-grants access. Assets: credentials, SSH/cloud access, browser sessions, persistence (hooks/cron/systemd/launchd).

access-quarantine assumes the local user running it is trusted and the machine is not fully root-compromised. It inventories known access surfaces, quarantines reversibly, and produces evidence. It does not: revoke provider-side keys, kill processes, inspect secret values, detect unknown persistence, or replace EDR/forensics. Quarantine directory is mode 0700, backups 0600. Restore verifies hashes and refuses overwrites.

Moved/stripped config != revoked grant and != stopped process: provider-side credentials remain valid until rotated/revoked, and already-running agents/containers keep running until stopped separately. Reports omit known secret values and command arguments, URL query/userinfo, and process command lines. Arbitrary sensitive path/name formats may be missed; keep reports private.

## Honest boundaries (v1.3.1)

Apply/restore have been qualified on synthetic fixtures only; live incident workflows and provider revocation have not been qualified.

- **Same-UID self-bypass:** anything running as you can read the quarantine backups, delete the lock, edit the manifest, or simply re-create access. This is preventive hygiene and incident evidence, not a security boundary against code already running as you. Restore is not gated by a password because a same-UID attacker could bypass that too; protect the account itself (OS login, disk encryption, least-privilege users).
- **Live processes persist:** quarantining config does not stop running agents/containers or revoke provider grants. Explicit --live inventory may list agent-like processes/containers (names only); static inventory does not; stop and rotate separately. `verify` proves config absence, not process death.
- **Hardlinks/xattr/ACL:** hardlinked files are moved by link+unlink (other link keeps content — check `verify` and link counts manually); cross-volume moves are refused rather than copying and deleting under an uncertain boundary. No claim is made that ACLs/xattrs provide a security boundary.
- **Restore drift:** selective JSON restore is three-way aware (backup fragment vs current file vs later edits) and refuses conflicts; whole-file restore refuses overwrite. Drift after quarantine is detected by `verify`, not auto-repaired.
- **Coverage is known-surface only:** unknown persistence, kernel/root compromise, browser profile internals beyond extensions, and provider-side grants are out of scope. A CLEAN verdict means "nothing found in scanned locations", never "machine is safe".

- **Path identity and concurrency:** intermediate symbolic links and non-regular files are refused for reads and mutations. Content identity is verified across the scan, journal and action; excessive/unreadable content is detected-only, not actionable. Node path operations are not atomic directory-handle confinement; a concurrent same-UID attacker can still race checks. Do not apply while untrusted code can modify these paths. Verification fails if a manifest has failed, partial, restored or missing entries.
