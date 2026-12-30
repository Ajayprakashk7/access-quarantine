#!/usr/bin/env node
import * as fs from "node:fs";
import * as path from "node:path";
import { scan, panic, restore, status, renderMarkdown, renderHtml } from "./index.js";
const args = process.argv.slice(2);
const cmd = args[0];
const flag = (n: string) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
const has = (n: string) => args.includes(n);
const only = args.filter((a, i) => args[i - 1] === "--only");
const home = flag("--home"); const project = flag("--project");
function writeReport(out: string, r: any) {
  fs.mkdirSync(out, { recursive: true });
  fs.writeFileSync(path.join(out, "report.json"), JSON.stringify(r, null, 2));
  fs.writeFileSync(path.join(out, "report.md"), renderMarkdown(r));
  fs.writeFileSync(path.join(out, "report.html"), renderHtml(r));
}
try {
  if (cmd === "scan" || cmd === "report") {
    const r = scan({ home, project });
    if (flag("--out")) writeReport(flag("--out")!, r);
    console.log(has("--json") ? JSON.stringify(r, null, 2) : renderMarkdown(r));
    process.exit(r.verdict === "CRITICAL-EXPOSURE" ? 2 : r.verdict === "HIGH-EXPOSURE" ? 1 : 0);
  } else if (cmd === "panic") {
    const r = scan({ home, project });
    const apply = has("--apply");
    const res = panic(r, { apply, all: has("--all"), only: only.length ? only : undefined });
    console.log(res.dryRun
      ? `DRY RUN — nothing changed. ${res.planned.length} item(s) would be quarantined:\n` + res.planned.map(i => `  ${i.id} [${i.risk}] ${i.category} ${i.name} (${i.location})`).join("\n") + `\nRe-run with --apply --all, or --apply --only <id> per item.`
      : `Panic ${res.manifest.status}: ${res.manifest.items.filter(i => i.status === "quarantined").length}/${res.manifest.items.length} quarantined. Manifest: ${res.manifest.id}\nRestore: access-quarantine restore ${res.manifest.id} [--only <id>]\nNote: moved/stripped config does not revoke provider grants or stop running processes — work the rotation checklist.`);
    if (!res.dryRun && res.manifest.status !== "complete") process.exit(2);
    if (flag("--out")) writeReport(flag("--out")!, r);
  } else if (cmd === "restore") {
    const id = args[1]; if (!id) throw new Error("Usage: restore <manifest-id> [--only <id>]");
    const m = restore(home || (await import("node:os")).homedir(), id, only.length ? only : undefined);
    console.log(`Restored from ${id}. Audit:\n` + m.audit.join("\n"));
  } else if (cmd === "status") {
    console.log(JSON.stringify(status(home || (await import("node:os")).homedir()), null, 2));
  } else {
    console.log("access-quarantine — machine access kill switch\n\nCommands:\n  scan [--home DIR] [--project DIR] [--out DIR] [--json]\n  panic [--apply --all | --apply --only <id>...]   (dry-run by default)\n  restore <manifest-id> [--only <id>]\n  status\n\nDry-run by default. Never deletes. Secret values never printed.");
    process.exit(cmd ? 2 : 0);
  }
} catch (e: any) { console.error(`Error: ${e.message}`); process.exit(2); }
