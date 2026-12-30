# Report privacy and inspection limits

Reports and manifests are **local private evidence**, not publication-safe
artifacts. Recognizable credential patterns in identifiers are redacted;
arbitrary secrets cannot reliably be recognized by shape alone. Review and
redact locally before sharing. An automatically redacted identifier or path is
reported as detected-only rather than using its redacted display text to target
an operation. Exact raw file names that are safe to persist are retained.

For permission allowlist entries, the exact string is matched by its SHA-256
selector rather than its display name; distinct entries that redact to the same
label retain separate IDs. This digest is not encryption: it may reveal guessed
short strings. Recovery uses the verified private backup, never the display
name. Older manifests without the exact selector digest require manual review
of the private backup for permission entry recovery. Refresh existing baselines
deliberately after inspecting changes: selector identity is now more precise.

Inspection gaps (unreadable, oversized, non-regular, symlinked or truncated
locations) are reported explicitly. A scan with gaps cannot report CLEAN.
The check/CI decision fails closed for incomplete inspection, baseline
saving refuses such scans, and blanket apply is refused. Explicitly selected
verified local items may still be handled after reviewing the gaps; mixed
manual-only and actionable selections are refused. Gaps do not prove compromise; review them locally.
A hygiene score summarizes observed exposures, not coverage or safety.

A directory move may encompass separately reported descendant grants. Both
parent and child report IDs identify that overlap; dry-run warns and automatic
parent moves are refused until child scopes can be reviewed first and a fresh
scan establishes non-overlapping operations. A whole-file move also affects
its other contents; review its full scope. These checks cannot guarantee every
access grant is found or provider credentials are revoked.

Repeated spaces in Markdown path labels are displayed as visible space symbols; the JSON identity remains exact. The private report is not an access boundary.

An explicitly requested live observation that is unavailable is recorded as an inspection gap. Static inventory deliberately does not collect it. No claim of successful host containment follows from local configuration verification.
