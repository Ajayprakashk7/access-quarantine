# Credits — borrowed ideas, own code

Checked 2026-12-30. No code, text, or assets were copied from any project
below. Features are clean-room equivalents written for access-quarantine.
Where a licence is permissive, we still wrote our own implementation;
attribution here is for the ideas.

| Project | Licence (checked) | Idea borrowed | Our equivalent |
|---|---|---|---|
| [agent-killswitch](https://github.com/BlackBadHope/agent-killswitch) (integrity-killswitch) | MIT | Tighten-only asymmetry: anyone can tighten, loosening/restoring is deliberate; fail-closed hook exit codes with vendor JSON | Baseline overwrite requires explicit `--force` after diff review; `check` command exits 2 with JSON block decision for PreToolUse-style hooks. We do **not** do process-tree ancestry checks, network cutoff, or process freezing. |
| Snyk Agent Scan | Proprietary service/CLI terms — **no reuse** | Inventory + skill risk classes (prompt injection, credential handling, hardcoded secrets), toxic flows (dangerous combinations) | Static, offline skill-content pattern scan (counts only, values redacted) and AQ-TF toxic-flow combinations. We never execute MCP servers and never upload anything. |
| [skillreaper](https://github.com/thousandflowers/skillreaper) | MIT | Loaded-vs-fired evidence from session transcripts; incomplete evidence never becomes a removal verdict | `scan --transcripts DIR` counts name mentions only (content never stored/printed); never-mentioned items are labelled removal *candidates* with a rare-use warning. |
| Credential scanners (gitleaks/trufflehog class) | MIT/Apache (various) | Secret-shape detection | Shape patterns in skill scan; matched values are never printed. |
| Lynis (CISOfy) | **GPLv3 — no code/text reused** | Hardening index as a trend, suggestions with stable IDs, scheduled audit + diff | Hygiene score (trend, not a grade), AQ-00x recommendations, scheduled read-only diff docs. |
| osquery | Apache-2.0 | Differential results: report what changed since last run | Baseline diff (added/removed/changed grants). |

Differentiation remains: whole-machine (not only AI) preventive inventory +
baseline/policy/CI + reversible quarantine, offline, zero dependencies.
