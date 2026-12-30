#!/usr/bin/env node
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { execFileSync } from "node:child_process";
import { scan, panic, restore, status, verifyQuarantine, renderMarkdown, renderHtml, saveBaseline, loadBaseline, diffBaseline, renderDiffMarkdown, loadPolicy, evaluatePolicy, renderPolicyMarkdown, usageEvidence, toxicFlows, recommendations, RISK_RANK, type Risk } from "./index.js";

const HELP = `access-quarantine — preventive machine-access hygiene (panic quarantine is the fallback)

Preventive workflow:
  scan --save-baseline baseline.json          record today's access grants (0600, do not commit)
  diff --baseline baseline.json               new/removed/changed grants + hygiene trend
  review --policy policy.json [--baseline b]  policy violations + review reminders
  check --baseline b [--policy p]             hook-friendly: exit 2 + JSON block on new/changed high-risk grants
  scan --transcripts DIR                      loaded-vs-fired usage evidence (names counted, content never stored)
  scan --baseline b --policy p --ci           CI/pre-commit: fail on new/changed high-risk grants or policy violations
                                              (--fail-on-new low|medium|high|critical, default high)

Inventory / incident fallback:
  scan [--home DIR] [--project DIR] [--out DIR] [--json] [--live | --no-live]
  panic [--apply --all | --apply --only <id>...]   (dry-run by default; ids are content-bound)
  verify <manifest-id>                        post-quarantine proof: absent/stripped + backups intact
  restore <manifest-id> [--only <id>]
  status

Read-only by default. Never deletes. Secret values never printed.
Static scan by default; --live explicitly opts into host process/docker/crontab and ambient environment inspection (names only).
--no-live keeps collection static; status/verify/restore never collect live data.`;

const VALUE_FLAGS = new Set(["--home", "--project", "--out", "--save-baseline", "--baseline", "--policy", "--transcripts", "--fail-on-new", "--only"]);
const BOOL_FLAGS = new Set(["--json", "--ci", "--force", "--apply", "--all", "--no-live", "--live", "--help", "-h"]);
function parseArgs(argv: string[]) {
  const cmd = argv[0];
  const flags = new Map<string, string[]>(); const bools = new Set<string>(); const positional: string[] = [];
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--") && a.includes("=")) {
      const [k, ...rest] = a.split("="); const v = rest.join("=");
      if (BOOL_FLAGS.has(k)) throw new Error(`Flag ${k} takes no value.`);
      if (!VALUE_FLAGS.has(k)) throw new Error(`Unknown flag ${k}. Run with --help.`);
      if (!v) throw new Error(`Flag ${k} requires a value.`);
      flags.set(k, [...(flags.get(k) || []), v]);
    } else if (VALUE_FLAGS.has(a)) {
      const v = argv[i + 1];
      if (v === undefined || v.startsWith("--")) throw new Error(`Flag ${a} requires a value (refusing to guess — a missing --only must never mean "all").`);
      flags.set(a, [...(flags.get(a) || []), v]); i++;
    } else if (BOOL_FLAGS.has(a)) bools.add(a);
    else if (a.startsWith("-")) throw new Error(`Unknown flag ${a}. Run with --help.`);
    else positional.push(a);
  }
  for (const [k, v] of flags) if (k !== "--only" && v.length > 1) throw new Error(`Flag ${k} given more than once.`);
  return { cmd, flags, bools, positional,
    flag: (n: string) => flags.get(n)?.[0], only: flags.get("--only") || [], has: (n: string) => bools.has(n) };
}
function requireDir(p: string | undefined, label: string) {
  if (p === undefined) return undefined;
  const abs = path.resolve(p);
  let st: fs.Stats; try { st = fs.lstatSync(abs); } catch { throw new Error(`${label} ${p} does not exist (refusing to report a false CLEAN).`); }
  if (!st.isDirectory()) throw new Error(`${label} ${p} is not a directory.`);
  return abs;
}
function collectLive(): { processes?: string; docker?: string; crontab?: string; cronDirs?: string[]; liveGaps: {location:string;reason:string}[] } {
  const out:{processes?:string;docker?:string;crontab?:string;cronDirs?:string[];liveGaps:{location:string;reason:string}[]}={liveGaps:[]};
  try { out.processes = execFileSync("ps", ["-axo", "pid=,comm="], { encoding: "utf8", timeout: 3000 }); } catch {out.liveGaps.push({location:"process inventory",reason:"Requested process observation unavailable"});}
  try {
    // Ambient Docker context/host may point to a remote machine.
    const env={...process.env};delete env.DOCKER_HOST;delete env.DOCKER_CONTEXT;
    const local=process.platform==="win32"?"npipe:////./pipe/docker_engine":"unix:///var/run/docker.sock";
    out.docker=execFileSync("docker",["--host",local,"ps","--format","{{.ID}} {{.Image}} {{.Status}}"],{encoding:"utf8",timeout:3000,env});
  }catch{out.liveGaps.push({location:"local Docker inventory",reason:"Requested local daemon observation unavailable"});}
  try { out.crontab = execFileSync("crontab", ["-l"], { encoding: "utf8", timeout: 3000, stdio: ["ignore", "pipe", "ignore"] }); } catch {out.liveGaps.push({location:"installed crontab",reason:"Requested crontab observation unavailable or not installed"});}
  out.cronDirs = ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly"].filter(d => fs.existsSync(d));
  return out;
}
function writeReport(out: string, r: any) {
  const abs = path.resolve(out);
  fs.mkdirSync(abs, { recursive: true, mode: 0o700 });
  const writePrivate = (name: string, data: string) => {
    const file = path.join(abs, name); const tmp = `${file}.tmp-${process.pid}`;
    const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
    try { fs.fchmodSync(fd, 0o600); fs.writeFileSync(fd, data); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, file); // replaces symlink itself, never follows it
  };
  writePrivate("report.json", JSON.stringify(r, null, 2));
  writePrivate("report.md", renderMarkdown(r));
  writePrivate("report.html", renderHtml(r));
}

try {
  const { cmd, flag, only, has, positional } = parseArgs(process.argv.slice(2));
  if (!cmd || cmd === "--help" || cmd === "-h" || has("--help") || has("-h")) { console.log(HELP); process.exit(cmd ? 0 : 0); }
  const home = requireDir(flag("--home"), "--home");
  const project = requireDir(flag("--project"), "--project");
  const thresholdRaw = flag("--fail-on-new") || "high";
  if (!(thresholdRaw in RISK_RANK)) throw new Error("--fail-on-new must be low|medium|high|critical.");
  const threshold = thresholdRaw as Risk;
  const scanCommands=new Set(["scan","report","diff","review","check","panic"]);
  if(has("--live")&&has("--no-live"))throw new Error("Choose either --live or --no-live.");
  if(has("--live")&&!scanCommands.has(cmd))throw new Error("--live is only valid for inventory/planning commands.");
  const liveEnabled=has("--live");
  const doScan=()=>{
    const {liveGaps,...live}=liveEnabled?collectLive():{liveGaps:[]};
    const r=scan({home,project,env:liveEnabled?process.env:{},...live});
    if(liveGaps.length){r.coverageGaps=[...(r.coverageGaps||[]),...liveGaps];if(r.verdict==="CLEAN"||r.verdict==="REVIEW")r.verdict="INCOMPLETE-SCAN";}
    if(!liveEnabled)r.disclaimer+=" Static scope: live processes, containers, installed crontab/system cron and ambient environment overrides were not inspected (use --live explicitly).";
    return r;
  };

  if (["scan", "report", "diff", "review", "check"].includes(cmd)) {
    if (positional.length) throw new Error(`Unexpected argument(s): ${positional.join(" ")}`);
    if (cmd !== "scan" && cmd !== "report" && (flag("--save-baseline") || flag("--out")))
      throw new Error(`${cmd} is read-only: --save-baseline/--out are only allowed with scan.`);
    if (flag("--save-baseline") && flag("--baseline") && path.resolve(flag("--save-baseline")!) === path.resolve(flag("--baseline")!))
      throw new Error("Refusing self-accepting baseline: --save-baseline and --baseline are the same file.");
    const baseline = flag("--baseline") ? loadBaseline(flag("--baseline")!) : undefined;
    const policy = flag("--policy") ? loadPolicy(flag("--policy")!) : undefined;
    if (cmd === "diff" && !baseline) throw new Error("diff requires --baseline <file> (create with scan --save-baseline).");
    if (cmd === "review" && !policy) throw new Error("review requires --policy <file>.");
    if (cmd === "check" && !baseline && !policy) throw new Error("check requires --baseline and/or --policy.");
    if (has("--ci") && !baseline && !policy) throw new Error("--ci requires --baseline and/or --policy.");
    const r = doScan();
    const diff = baseline ? diffBaseline(baseline, r) : undefined;
    const pol = policy ? evaluatePolicy(r, policy, new Date(), baseline) : undefined;
    const usage = flag("--transcripts") ? usageEvidence(r, requireDir(flag("--transcripts"), "--transcripts")!) : undefined;
    if (flag("--save-baseline")) {
      if (r.coverageGaps?.length) throw new Error("Refusing to save baseline from incomplete inspection; review skipped locations first.");
      const b = saveBaseline(r, flag("--save-baseline")!, { force: has("--force") });
      console.log(`Baseline saved to ${flag("--save-baseline")} (${b.items.length} grants, hygiene ${b.hygieneScore}/100, mode 0600 — do not commit it; it contains paths/fingerprints). Diff on a schedule: access-quarantine diff --baseline ${flag("--save-baseline")}`);
    }
    if (flag("--out")) writeReport(flag("--out")!, r);
    const fresh = diff ? diff.newAtOrAbove(threshold) : [];
    const incomplete = (r.coverageGaps?.length ?? 0) > 0;
    const gateFailed = incomplete || fresh.length > 0 || (pol ? !pol.compliant : false);
    if (cmd === "check") {
      console.log(JSON.stringify({ decision: gateFailed ? "block" : "allow",
        reason: incomplete ? "Inspection coverage incomplete; review skipped locations before proceeding." : gateFailed ? `${fresh.length} new/changed grant(s) at/above ${threshold}${pol && !pol.compliant ? `, ${pol.violations.length} policy violation(s)` : ""} — review with access-quarantine diff` : "no new/changed high-risk grants, policy compliant" }));
      process.exit(gateFailed ? 2 : 0);
    }
    if (has("--json")) {
      console.log(JSON.stringify({ report: r, toxicFlows: toxicFlows(r), recommendations: recommendations(r),
        diff: diff ? { ...diff, newAtOrAbove: undefined } : undefined, policy: pol, usage,
        ci: has("--ci") ? { pass: !gateFailed, fresh: fresh.map(f => f.name) } : undefined }, null, 2));
    } else if (cmd === "diff") {
      console.log(renderDiffMarkdown(diff!, r) + (pol ? renderPolicyMarkdown(pol) : ""));
    } else if (cmd === "review") {
      console.log(`# Access review\n\nVerdict: **${r.verdict}** · Hygiene ${r.hygieneScore}/100\n\n` + renderPolicyMarkdown(pol!));
    } else if (!flag("--save-baseline")) {
      console.log(renderMarkdown(r)
        + (usage ? "\n## Usage evidence (transcripts)\n\n" + usage.map(u => `- ${u.name}: ${u.mentions} mention(s) — ${u.verdict}`).join("\n") + "\n" : "")
        + (diff ? "\n" + renderDiffMarkdown(diff, r) : "") + (pol ? renderPolicyMarkdown(pol) : ""));
    } else if (diff || pol || usage) {
      console.log((diff ? renderDiffMarkdown(diff, r) : "") + (pol ? renderPolicyMarkdown(pol) : "")
        + (usage ? usage.map(u => `- ${u.name}: ${u.mentions} mention(s) — ${u.verdict}`).join("\n") + "\n" : ""));
    }
    if (has("--ci")) {
      if (gateFailed) { if(incomplete) console.error("CI FAIL: inspection coverage incomplete."); console.error(`CI FAIL: ${fresh.length} new/changed grant(s) at/above ${threshold}: ${fresh.map(f => f.name).join(", ")}${pol && !pol.compliant ? `; ${pol.violations.length} policy violation(s)` : ""}. Review, then update baseline/policy deliberately.`); process.exit(1); }
      if (!has("--json")) console.log("CI PASS: no new/changed grants at/above threshold, policy compliant.");
      process.exit(0);
    }
    if (cmd === "diff" || cmd === "review") process.exit(incomplete ? 2 : pol && !pol.compliant ? 1 : 0);
    process.exit(incomplete ? 2 : flag("--save-baseline") ? 0 : r.verdict === "CRITICAL-EXPOSURE" ? 2 : r.verdict === "HIGH-EXPOSURE" ? 1 : 0);
  } else if (cmd === "panic") {
    if (positional.length) throw new Error(`Unexpected argument(s): ${positional.join(" ")}`);
    if (has("--all") && only.length) throw new Error("Use either --all or --only <id>, not both.");
    if(has("--apply")&&!has("--all")&&!only.length)throw new Error("Refusing to apply without --all or --only <id>.");
    const r = doScan();
    const res = panic(r, { apply: has("--apply"), all: has("--all"), only: only.length ? only : undefined });
    console.log(res.dryRun
      ? `DRY RUN — nothing changed. ${res.planned.length} item(s) would be quarantined:\n` + res.planned.map(i => `  ${i.id} [${i.risk}] ${i.category} ${i.name} (${i.location})`).join("\n") + `\nRe-run with --apply --all, or --apply --only <id> per item. Ids are bound to exact file content; if config changes, re-scan.`
      : `Panic ${res.manifest.status}: ${res.manifest.items.filter(i => i.status === "quarantined").length}/${res.manifest.items.length} quarantined. Manifest: ${res.manifest.id}\nVerify: access-quarantine verify ${res.manifest.id}\nRestore: access-quarantine restore ${res.manifest.id} [--only <id>]\nNote: moved/stripped config does not revoke provider grants or stop running processes — work the rotation checklist.`);
    if(!liveEnabled)console.log("Static scope: live host and ambient environment overrides not inspected.");
    if(r.coverageGaps?.length)console.log("Inspection coverage incomplete: "+r.coverageGaps.length+" gap(s). Review the scan report locally before any action.");
    if (res.dryRun) for(const warning of res.manifest.audit.filter(a=>a.includes("overlapping move refused"))) console.log(warning);
    if (flag("--out")) writeReport(flag("--out")!, r);
    if (!res.dryRun && res.manifest.status !== "complete") process.exit(2);
  } else if (cmd === "restore" || cmd === "verify") {
    if (positional.length !== 1) throw new Error(`Usage: ${cmd} <manifest-id>${cmd === "restore" ? " [--only <id>]" : ""}`);
    if (cmd === "verify") {
      const v = verifyQuarantine(home || os.homedir(), positional[0]);
      console.log(JSON.stringify(v, null, 2));
      process.exit(v.ok ? 0 : 1);
    }
    const m = restore(home || os.homedir(), positional[0], only.length ? only : undefined);
    console.log(`Restored from ${positional[0]}. Audit:\n` + m.audit.join("\n"));
  } else if (cmd === "status") {
    if (positional.length) throw new Error(`Unexpected argument(s): ${positional.join(" ")}`);
    const s = status(home || os.homedir());
    console.log(JSON.stringify(s, null, 2));
    if (s.some(x => x.status === "corrupt")) process.exit(1);
  } else {
    console.error(`Unknown command "${cmd}".\n\n${HELP}`);
    process.exit(2);
  }
} catch (e: any) { console.error(`Error: ${e.message}`); process.exit(2); }
