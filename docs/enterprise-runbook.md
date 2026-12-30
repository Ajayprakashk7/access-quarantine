# Enterprise incident runbook

1. Isolate host from network (do not power off if forensics needed).
2. `access-quarantine scan --out incident-report` — attach JSON/MD/HTML to ticket.
3. `access-quarantine panic` — review dry-run list with owner.
4. `access-quarantine panic --apply --all` — quarantine; note manifest id.
5. Work the rotation checklist: revoke SSH/cloud/registry/API credentials at providers.
6. Investigate root cause; rebuild trust item by item: `restore <id> --only <item>`.
7. Keep audit log + manifest with incident record.

8. Stop running agents/containers separately — quarantine moves config, it does not kill processes or revoke provider grants. Treat the rotation checklist as mandatory, not optional.
