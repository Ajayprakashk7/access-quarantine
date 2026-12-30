
import { createHash, randomUUID } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

export type Risk = "critical" | "high" | "medium" | "low";
export type Action = "quarantine-file" | "quarantine-dir" | "strip-json-keys" | "strip-toml-sections" | "detected-only";
export interface Item {
  id: string; category: string; agent: string; name: string; location: string;
  risk: Risk; score: number; action: Action; detail: string;
  credentialNames: string[]; jsonKeys?: string[]; jsonPath?: string[]; manual?: string;
  lastModified?: string; staleHint?: string;
  selectorHash?: string; identityHash?: string;
  scopeIncludes?: string[]; coveredBy?: string[];
}
export const DISCLAIMER = "Quarantine moves or strips local configuration only. It does NOT revoke provider-side grants or credentials, and does NOT stop already-running processes or containers. Rotate/revoke credentials at each provider and stop running processes separately.";
export interface ScanOptions { home?: string; project?: string; platform?: string; processes?: string; docker?: string; crontab?: string; cronDirs?: string[]; env?: Record<string, string | undefined>; }
export interface CoverageGap { location: string; reason: string; }
export interface Report {
  generatedAt: string; home: string; project: string; verdict: string;
  counts: Record<string, number>; riskCounts: Record<Risk, number>; hygieneScore: number;
  items: Item[]; rotationChecklist: string[]; inputHashes: Record<string, string>; disclaimer: string;
  coverageGaps?: CoverageGap[];
}
export type ItemStatus = "planned" | "quarantined" | "failed" | "restored" | "restore-failed" | "skipped";
export interface ManifestItem extends Item {
  backup?: string; originalHash?: string; appliedAt?: string; status?: ItemStatus; error?: string;
  mode?: number; parentMode?: number; kind?: "file" | "dir" | "symlink" | "json"; identity?: { dev: number; ino: number };
  /** Legacy field: secret fragments must NEVER be stored; restore re-extracts from verified backup. */
  restoreFragment?: never;
}
export interface Manifest { id: string; createdAt: string; home: string; project?: string; roots?: string[]; items: ManifestItem[]; audit: string[]; restoredAt?: string; status?: "planned" | "complete" | "partial" | "failed"; disclaimer?: string; }

const SECRET_NAME = /(^|[_-])(KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL|AUTH|PRIVATE|SESSION|COOKIE|BEARER|DSN)([_-]|$)|apiKey|accessToken|clientSecret|privateKey|DATABASE_URL|REDIS_URL|CONNECTION_STRING|WEBHOOK_URL|MNEMONIC/i;
/** Strip control characters (report/log injection via filenames, server names, hosts). */
export const sanitizeText = (s: string) => String(s).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, " ").replace(/\s+/g, " ").trim();
/** Scrub anything secret-bearing from free text before it can reach a report/audit line. */
export function redactText(s: string): string {
  return sanitizeText(s)
    .replace(/\b([a-z][a-z0-9+.-]*):\/\/([^\s"'<>\/?#@]+@)?([A-Za-z0-9.-]+(?::\d+)?)(?:[^\s"'<>]*)?/gi, (_m, scheme, _ui, host) => `${scheme}://${host}/[redacted]`)
    .replace(/\b(Bearer|Basic)\s+\S+/gi, "$1 [redacted]")
    .replace(/\b(authorization|cookie|x-api-key)\s*:\s*\S+(?:\s+\S+)?/gi, "$1: [redacted]")
    .replace(/((?:--?[A-Za-z0-9_-]*(?:key|token|secret|password|passwd|pwd|credential|auth)[A-Za-z0-9_-]*)(?:=|\s+))(?:"[^"]*"|'[^']*'|\S+)/gi, "$1[redacted]")
    .replace(/\b([A-Za-z][A-Za-z0-9_-]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL|AUTH|PRIVATE)[A-Za-z0-9_-]*)\s*[:=]\s*(?:"[^"]*"|'[^']*'|\S+)/gi, "$1=[redacted]")
    .replace(/(sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|glpat-[A-Za-z0-9_-]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AKIA[A-Z0-9]{12,}|AIza[A-Za-z0-9_-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}|npm_[A-Za-z0-9]{20,})/g, "[redacted]")
    .replace(/\b[A-Za-z0-9+/=_-]{40,}\b/g, "[redacted]");
}
// Exact operational paths must not be transformed into display strings.
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;
const secretShaped = (value: string) => redactText(value) !== sanitizeText(value);
const hiddenIdentifier = (value: string) => CONTROL.test(value) || secretShaped(value);
const hiddenPath = (value: string) => CONTROL.test(value) || value.split(/[\\/]/).some(secretShaped);
const displayLocation = (value: string): string => hiddenPath(value) ? "[location redacted; review locally]" : value;
const safeLabel = (s: string) => { const b = path.basename(String(s).trim().split(/\s+/)[0] || ""); return /^[A-Za-z0-9._-]{1,64}$/.test(b) ? b : "[redacted]"; };
/** Names only: command basename or URL scheme+host. Args, paths, query and userinfo never surface. */
function transportLabel(cfg: any): string {
  if (cfg?.url) { try { const u = new URL(String(cfg.url)); return `remote ${u.protocol}//${u.hostname} (path/query/userinfo redacted)`; } catch { return "remote endpoint (redacted)"; } }
  if (cfg?.command) return `local command ${safeLabel(String(cfg.command))} (arguments redacted)`;
  return "unknown transport";
}
export const sha256 = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");
/** Reject intermediate symbolic links before even opening the final object.
 * Final symlinks can be identified/moved as links, never dereferenced.
 * Node has no openat/O_PATH API, so this is a fail-closed best effort, not
 * an atomic confinement guarantee against a concurrent same-UID adversary. */
function assertNoSymlinkAncestors(p: string) {
  const abs=path.resolve(p), parent=path.dirname(abs);
  let cur=path.parse(parent).root;
  for (const part of parent.slice(cur.length).split(path.sep).filter(Boolean)) {
    cur=path.join(cur,part);
    let st: fs.Stats;
    try { st=fs.lstatSync(cur); } catch(e:any) { if(e.code==="ENOENT") return; throw e; }
    if(st.isSymbolicLink() || !st.isDirectory()) throw new Error("Unsafe intermediate path component; refusing access.");
  }
}
function safeLstat(p:string) { assertNoSymlinkAncestors(p); return fs.lstatSync(p); }
const exists = (p: string) => { try { safeLstat(p); return true; } catch { return false; } };
function presentOrThrow(p:string){try{safeLstat(p);return true;}catch(e:any){if(e?.code==="ENOENT")return false;throw e;}}
const isDir = (p: string) => { try { return safeLstat(p).isDirectory(); } catch { return false; } };
const isLink = (p: string) => { try { return safeLstat(p).isSymbolicLink(); } catch { return false; } };
const MAX_READ = 2 * 1024 * 1024;
function sameStat(a:fs.Stats,b:fs.Stats) { return a.dev===b.dev && a.ino===b.ino && a.mode===b.mode && a.size===b.size && a.mtimeMs===b.mtimeMs && a.ctimeMs===b.ctimeMs; }
/** Read regular files only, with no-follow, nonblocking open and identity checks. */
function readSafe(p: string, max = MAX_READ): string | null {
  let fd: number;
  let before:fs.Stats;
  try {
    before=safeLstat(p);
    if (!before.isFile() || before.size > max) return null;
    const flags=fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
    fd=fs.openSync(p,flags);
  } catch { return null; }
  try {
    const opened=fs.fstatSync(fd);
    if(!opened.isFile() || !sameStat(before,opened))return null;
    const buf=Buffer.alloc(max+1);let off=0;
    while(off<=max){const n=fs.readSync(fd,buf,off,max+1-off,null);if(!n)break;off+=n;}
    if(off>max || !sameStat(opened,fs.fstatSync(fd)) || !sameStat(opened,safeLstat(p)))return null;
    return buf.subarray(0,off).toString("utf8");
  } catch{return null;} finally{try{fs.closeSync(fd);}catch{}}
}
const read = (p: string) => readSafe(p) ?? "";
const list = (p: string) => { try { if(isLink(p)||!isDir(p))return [] as string[];return fs.readdirSync(p).sort().slice(0,10000); } catch{return [] as string[];} };
function item(category: string, agent: string, name: string, location: string, risk: Risk, action: Action, detail: string, credentialNames: string[] = [], jsonKeys?: string[], manual?: string): Item {
  const score = { critical: 40, high: 25, medium: 12, low: 4 }[risk];
  // Provisional id; scan() assigns stable content-derived ids after dedupe.
  const hiddenLoc = hiddenPath(location);
  const hiddenKeys = jsonKeys?.some(hiddenIdentifier);
  const hidden = hiddenLoc || hiddenKeys;
  const identityHash = hidden ? sha256(JSON.stringify([location, jsonKeys || []])) : undefined;
  return { id: category, category, agent: redactText(agent), name: redactText(name) || "[unnamed]",
    location: hiddenLoc ? displayLocation(location) : location, risk, score,
    action: hidden ? "detected-only" : action, detail: redactText(detail),
    credentialNames: [...new Set(credentialNames.filter(n => /^[A-Za-z_][A-Za-z0-9_-]*$/.test(n) && !hiddenIdentifier(n)))].sort(),
    jsonKeys: hidden ? undefined : jsonKeys, identityHash,
    manual: hidden ? "Identifier or path redacted for privacy; review and act manually in the original configuration." : manual ? redactText(manual) : manual };
}
function setJsonPath(it: Item, jp: string[]): void {
  if (it.action === "detected-only" || jp.some(hiddenIdentifier)) {
    it.action = "detected-only";
    it.identityHash = sha256(JSON.stringify([it.identityHash || "", jp]));
    delete it.jsonKeys;
    delete it.jsonPath;
    it.manual = "Identifier or path redacted for privacy; review and act manually in the original configuration.";
  } else it.jsonPath = jp;
}
const isPermissionAllowPath = (jp: string[]) => (jp.length === 2 && jp[0] === "permissions" && jp[1] === "allow") || (jp.length === 1 && jp[0] === "allow");
const permissionSelectorMatches = (x: unknown, it: Item): boolean => {
  if (typeof x !== "string") return false;
  if (!it.selectorHash) throw new Error("Legacy permission selector lacks an exact digest; manual recovery from private backup required.");
  if (!/^[a-f0-9]{64}$/.test(it.selectorHash)) throw new Error("Invalid permission selector digest.");
  return sha256(x) === it.selectorHash;
};
const permissionArray = (j:any,jp:string[])=>{
  if(!isObj(j))throw new Error("Configuration is not an object; review locally.");
  if(jp.length!==1&&Object.hasOwn(j,"permissions")&&!isObj(j.permissions))throw new Error("Permissions ancestor changed type; review locally.");
  const target=jp.length===1?j:j.permissions;
  if(!target||!Object.hasOwn(target,"allow"))return [];
  if(!Array.isArray(target.allow))throw new Error("Permission allowlist changed type; review locally.");
  return target.allow;
};
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
/** Parse JSON, tolerating BOM and JSONC (comments/trailing commas) for inventory.
 *  jsonc=true means strip-rewrite would destroy comments: quarantine whole file instead. */
function parseJsonDetailed(p: string, reader: (p:string)=>string|null = readSafe): { value: any; jsonc: boolean } | null {
  const raw = reader(p); if (raw === null) return null;
  const text = raw.replace(/^\uFEFF/, "");
  try { return { value: JSON.parse(text), jsonc: false }; } catch {}
  const stripped = text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1").replace(/,\s*([}\]])/g, "$1");
  try { return { value: JSON.parse(stripped), jsonc: true }; } catch { return null; }
}
function parseJson(p: string): any { return parseJsonDetailed(p)?.value ?? null; }
function envNamesFromObject(obj: any): string[] {
  const out: string[] = [];
  const walk = (v: any, depth: number) => {
    if (!v || typeof v !== "object" || depth > 8) return;
    for (const [k, val] of Object.entries(v)) {
      if (SECRET_NAME.test(k)) out.push(k);
      if (typeof val === "string") for (const m of val.matchAll(/\$\{?([A-Za-z_][A-Za-z0-9_]{2,})/g)) if (SECRET_NAME.test(m[1])) out.push(m[1]);
      walk(val, depth + 1);
    }
  };
  walk(obj, 0); return out;
}
const OVERBROAD = [/^Bash$/, /^Bash\(\*:\*\)$/, /^Bash\(\*\)$/, /^(Skill|Task)\(\*\)$/, /^mcp__[A-Za-z0-9_-]+__\*$/, /^Bash\([^)]*\s\*\)$/, /^Bash\((python3?|node|bash|sh|zsh|powershell|pwsh|ruby|perl|php|env|xargs|find|awk|sed)(:\*|\s.*)?\)$/, /^\*$/, /^(WebFetch|WebSearch|Edit|Write|Read|NotebookEdit)\(\*{1,2}\)$/, /^mcp__\*$/, /dangerously/i, /bypassPermissions/, /approval.*never/i, /sandbox.*danger-full-access/i];
function mcpRisk(cfg: any): Risk {
  if (!cfg || typeof cfg !== "object") return "medium";
  const cmd = String(cfg.command || ""); const args: string[] = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
  const joined = [cmd, ...args].join(" ");
  if (/(curl|wget)[^|]*\|\s*(bash|sh)|--privileged|docker\.sock|type=bind,source=\/(,|\s)|-v\s+\/:\/|powershell[^ ]*\s+-enc/i.test(joined)) return "critical";
  const base = cmd.split(/[\\/]/).pop()?.toLowerCase() || "";
  if (["npx","bunx","uvx","pipx","docker","powershell","pwsh","bash","sh","zsh","python","python3","node"].includes(base)) return "high";
  if (cfg.url || envNamesFromObject(cfg).length || Object.keys(cfg.env || {}).length) return "high";
  return "medium";
}
const isObj = (v: any) => !!v && typeof v === "object" && !Array.isArray(v);
function scanMcpJsonFile(items: Item[], file: string, agent: string, label: string, probe: CoverageProbe) {
  if (!probe.exists(file)) return;
  if (probe.isLink(file)) { items.push(item("ai-config", agent, `${label} (symlink)`, file, "high", "quarantine-file", "Config is a symlink; target is never read. Quarantine moves the link itself.")); return; }
  const parsed = parseJsonDetailed(file, p => probe.read(p));
  if (!parsed || !isObj(parsed.value)) { probe.add(file,"JSON configuration could not be parsed"); items.push(item("ai-config", agent, `${label} (unparseable)`, file, "medium", "quarantine-file", "Config exists but is not valid JSON (or is oversized/non-regular); quarantine moves the whole file.")); return; }
  const j = parsed.value;
  if (parsed.jsonc) { items.push(item("ai-config", agent, `${label} (JSONC)`, file, "high", "quarantine-file", "Config uses comments/trailing commas (JSONC); key-strip would destroy comments, so quarantine moves the whole file.")); return; }
  const containers: [string[], any][] = [];
  for (const c of ["mcpServers", "mcp_servers", "servers"]) if (isObj(j[c])) containers.push([[c], j[c]]);
  // Claude Code stores per-project servers nested in ~/.claude.json — a classic false negative.
  if (isObj(j.projects)) for (const [proj, cfg] of Object.entries<any>(j.projects))
    if (isObj(cfg) && isObj(cfg.mcpServers)) containers.push([["projects", proj, "mcpServers"], cfg.mcpServers]);
  for (const [prefix, servers] of containers) for (const [name, cfg] of Object.entries<any>(servers)) {
    if (DANGEROUS_KEYS.has(name)) { items.push(item("ai-config", agent, `${label} (dangerous key)`, file, "critical", "quarantine-file", "MCP server name is a prototype-pollution key; quarantine moves the whole file.")); continue; }
    const it = item("ai-mcp", agent, name, file, mcpRisk(cfg), "strip-json-keys",
      `MCP server via ${transportLabel(cfg)}. Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.`,
      envNamesFromObject(cfg), [[...prefix, name].join(".")]);
    setJsonPath(it, [...prefix, name]); items.push(it);
  }
  for (const [jp, perms] of [
    [["permissions", "allow"], j?.permissions?.allow], [["allow"], j.allow],
  ] as [string[], unknown][]) if (Array.isArray(perms)) for (const p of perms) if (typeof p === "string" && OVERBROAD.some(r => r.test(p))) {
    const it = item("ai-permission", agent, p, file, "critical", "strip-json-keys", "Overbroad permission allowlist entry: equivalent to arbitrary code execution.", [], [jp.join(".")]);
    setJsonPath(it, jp);
    it.selectorHash = sha256(p);
    items.push(it);
  }
  if (isObj(j.hooks) && Object.keys(j.hooks).length)
    { const it = item("ai-hook", agent, Object.keys(j.hooks).join(", "), file, "high", "strip-json-keys", "Hooks run shell commands automatically on agent events.", envNamesFromObject(j.hooks), ["hooks"]); setJsonPath(it, ["hooks"]); items.push(it); }
  if (j.permissions?.defaultMode === "bypassPermissions")
    { const it = item("ai-permission", agent, "bypassPermissions", file, "critical", "strip-json-keys", "Permission prompts bypassed entirely.", [], ["permissions.defaultMode"]); setJsonPath(it, ["permissions", "defaultMode"]); items.push(it); }
}
const SKIP_DIR_ENTRIES = new Set([".DS_Store", ".gitkeep", ".git", "README.md", "Thumbs.db", "desktop.ini"]);
function scanDirItemsFile(items: Item[], dir: string, category: string, agent: string, risk: Risk, detail: string, probe: CoverageProbe, filter?: (name: string) => boolean) {
  if (probe.exists(dir) && (probe.isLink(dir) || !probe.isDir(dir))) {
    items.push(item(category, agent, `${path.basename(dir)} (symlink/unreadable root)`, dir, "high", "quarantine-file",
      "Access root is a symlink or unreadable; contents were NOT scanned, so absence here is not evidence of safety. Quarantine moves the link."));
    return;
  }
  for (const name of probe.list(dir)) {
    if (SKIP_DIR_ENTRIES.has(name) || name.startsWith(".")) continue;
    if (filter && !filter(name)) continue;
    const p = path.join(dir, name);
    items.push(item(category, agent, name, p, risk, probe.isDir(p) ? "quarantine-dir" : "quarantine-file", detail));
  }
}

// --- Strict TOML section handling (Codex): per-server strip, preserve unrelated text ---
export function parseTomlKeyParts(s: string): string[] | null {
  const parts: string[] = []; let rest = s.trim();
  while (rest) {
    const m = rest.match(/^(?:"([^"]*)"|'([^']*)'|([A-Za-z0-9_-]+))\s*(?:\.\s*)?/);
    if (!m) return null;
    parts.push(m[1] ?? m[2] ?? m[3]); rest = rest.slice(m[0].length);
    if (rest && !m[0].includes(".")) return null;
  }
  return parts.length ? parts : null;
}
export interface TomlSection { parts: string[] | null; header: string; lines: string[]; }
export function splitTomlSections(text: string): TomlSection[] {
  const sections: TomlSection[] = [{ parts: [], header: "", lines: [] }];
  for (const line of text.split("\n")) {
    const m = line.match(/^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$/);
    if (m) sections.push({ parts: parseTomlKeyParts(m[1]), header: line, lines: [line] });
    else sections[sections.length - 1].lines.push(line);
  }
  return sections;
}
const isServerSection = (s: TomlSection, name: string) => !!s.parts && s.parts[0] === "mcp_servers" && s.parts[1] === name;
export function tomlServerNames(text: string): { names: string[]; ambiguous: boolean } {
  if (/^\s*mcp_servers\s*=/m.test(text)) return { names: [], ambiguous: true }; // inline table: whole-file only
  const names: string[] = []; let ambiguous = false;
  for (const s of splitTomlSections(text)) {
    if (s.parts === null && s.header) ambiguous = true;
    if (s.parts?.length === 2 && s.parts[0] === "mcp_servers") {
      if (names.includes(s.parts[1])) ambiguous = true; else names.push(s.parts[1]);
    }
  }
  return { names, ambiguous };
}
export function stripTomlServer(text: string, name: string): string {
  return splitTomlSections(text).filter(s => !isServerSection(s, name)).flatMap(s => s.lines).join("\n");
}
export function extractTomlServer(text: string, name: string): string | null {
  const secs = splitTomlSections(text).filter(s => isServerSection(s, name));
  return secs.length ? secs.flatMap(s => s.lines).join("\n") : null;
}


// Missing optional locations are normal; an existing location which cannot
// be inspected must never count as clean. Record the reason without secrets.
class CoverageProbe {
  readonly gaps = new Map<string,CoverageGap>();
  constructor(private roots: string[]) {}
  add(location: string, reason: string) {
    const key = JSON.stringify([location, reason]);
    if (!this.gaps.has(key) && this.gaps.size < 10000)
      this.gaps.set(key, {location: displayLocation(location), reason});
    else if (this.gaps.size === 10000 && !this.gaps.has("coverage-cap"))
      this.gaps.set("coverage-cap", {location: "[additional locations omitted]", reason: "Coverage gap reporting limit reached"});
  }
  stat(p:string):fs.Stats|undefined {
    const abs=path.resolve(p);
    try{
      const st=safeLstat(abs);
      if(st.isSymbolicLink())this.add(p,"Symlink target not inspected");
      return st;
    }catch(e:any){
      if(e?.code!=="ENOENT")this.add(abs,"Location inaccessible or unsafe symlink/non-directory ancestor");
      return undefined;
    }
  }
  exists(p: string) { return !!this.stat(p); }
  isLink(p: string) {
    const st = this.stat(p); if (st?.isSymbolicLink()) { this.add(p, "Symlink target not inspected"); return true; }
    return false;
  }
  isDir(p: string) {
    const st = this.stat(p);
    if (st?.isSymbolicLink()) this.add(p, "Symlink target not inspected");
    return !!st?.isDirectory();
  }
  read(p: string, max = MAX_READ): string|null {
    const st = this.stat(p); if (!st) return null;
    if (!st.isFile() || st.size > max) { this.add(p, st.isSymbolicLink() ? "Symlink target not inspected" : st.size > max ? "File exceeds inspection size limit" : "Non-regular file not inspected"); return null; }
    const out = readSafe(p, max);
    if (out === null) this.add(p, "File unreadable, changed, or exceeds inspection limit");
    return out;
  }
  list(p: string): string[] {
    const st = this.stat(p); if (!st) return [];
    if (!st.isDirectory()) { this.add(p, "Directory unreadable or symlink; contents not inspected"); return []; }
    try {
      const entries = fs.readdirSync(p).sort();
      if (entries.length > 10000) this.add(p, "Directory enumeration exceeds 10000 entries; coverage truncated");
      return entries.slice(0,10000);
    } catch { this.add(p, "Directory enumeration failed"); return []; }
  }
}
function annotateScopes(items: Item[]): void {
  for (const it of items) { delete it.scopeIncludes; delete it.coveredBy; }
  const directories = new Map<string, Item[]>();
  for (const it of items) if (it.action === "quarantine-dir")
    directories.set(it.location, [...(directories.get(it.location) || []), it]);
  for (const it of items) if (path.isAbsolute(it.location)) {
    for (let ancestor = path.dirname(it.location); ancestor !== it.location; ancestor = path.dirname(ancestor)) {
      for (const parent of directories.get(ancestor) || []) {
        (parent.scopeIncludes ??= []).push(it.id);
        (it.coveredBy ??= []).push(parent.id);
      }
      if (path.dirname(ancestor) === ancestor) break;
    }
  }
}
export function scan(opts: ScanOptions = {}): Report {
  // Absolute roots always: relative --home/--project must quarantine AND restore.
  const home = path.resolve(opts.home || os.homedir());
  const project = path.resolve(opts.project || process.cwd());
  if (hiddenPath(home) || hiddenPath(project)) throw new Error("Scan root contains a privacy-sensitive identifier or control character; refusing to persist it.");
  const platform = opts.platform || process.platform;
  for (const root of [home,project]) {
    assertNoSymlinkAncestors(root);
    const st=fs.lstatSync(root);
    if (!st.isDirectory() || st.isSymbolicLink()) throw new Error("Scan root must be a real directory; refusing symlink root.");
  }

  const probe = new CoverageProbe([home, project]);
  const exists = (p:string) => probe.exists(p);
  const isDir = (p:string) => probe.isDir(p);
  const isLink = (p:string) => probe.isLink(p);
  const list = (p:string) => probe.list(p);
  const read = (p:string) => probe.read(p) ?? "";
  const parseJson = (p:string) => { const parsed=parseJsonDetailed(p, f => probe.read(f)); if(!parsed && probe.exists(p)) probe.add(p,"JSON configuration could not be parsed"); return parsed?.value ?? null; };
  const scanMcpJson = (items:Item[],file:string,agent:string,label:string) => scanMcpJsonFile(items,file,agent,label,probe);
  const scanDirItems = (items:Item[],dir:string,category:string,agent:string,risk:Risk,detail:string,filter?:(name:string)=>boolean) => scanDirItemsFile(items,dir,category,agent,risk,detail,probe,filter);
  const items: Item[] = []; const hashes: Record<string, string> = {};
  const H = (...p: string[]) => path.join(home, ...p);
  const P = (...p: string[]) => path.join(project, ...p);
  // A blocked intermediate root is an observation, not clean coverage.
  for (const root of [...new Set([home,project])]) for (const sub of [".claude",".codex",".agents",".cursor",".gemini",".vscode",".config",".ssh",".aws",".azure",".kube",".docker",".mozilla","Library","AppData",".codeium",".copilot",".local"]) {
    const loc=path.join(root,sub);
    if(isLink(loc))items.push(item("coverage-gap","Scanner",sub,loc,"high","detected-only","Known access root is a symbolic link; its contents were not inspected.",[],undefined,"Review the target separately only if explicitly authorized."));
  }


  // --- AI agents ---
  scanMcpJson(items, H(".claude.json"), "Claude Code", "~/.claude.json");
  scanMcpJson(items, H(".claude", "settings.json"), "Claude Code", "settings");
  scanMcpJson(items, P(".mcp.json"), "Claude Code / MCP", ".mcp.json");
  scanMcpJson(items, P(".claude", "settings.json"), "Claude Code", "project settings");
  scanMcpJson(items, P(".claude", "settings.local.json"), "Claude Code", "project-local settings");
  scanMcpJson(items, H(".claude", "settings.local.json"), "Claude Code", "local settings");
  const desktop = platform === "darwin" ? H("Library", "Application Support", "Claude", "claude_desktop_config.json")
    : platform === "win32" ? H("AppData", "Roaming", "Claude", "claude_desktop_config.json")
    : H(".config", "Claude", "claude_desktop_config.json");
  scanMcpJson(items, desktop, "Claude Desktop", "desktop config");
  scanDirItems(items, H(".claude", "skills"), "ai-skill", "Claude Code", "high", "Skill: instructions + possible scripts the agent follows. Quarantine moves the directory.");
  scanDirItems(items, H(".claude", "plugins"), "ai-plugin", "Claude Code", "high", "Plugin installed for the agent. Quarantine moves the directory.");
  scanDirItems(items, P(".claude", "skills"), "ai-skill", "Claude Code (project)", "high", "Project skill. Quarantine moves the directory.");
  // Codex TOML: ONE whole-file item naming every server — selective restore of a
  // whole-file move must never silently re-enable other servers.
  const scanCodex = (codex: string, agent: string) => {
    if (!exists(codex)) return;
    if (isLink(codex)) { items.push(item("ai-config", agent, "config.toml (symlink)", codex, "high", "quarantine-file", "Codex config is a symlink; target never read. Quarantine moves the link.")); return; }
    const full = probe.read(codex);
    if (full === null) { items.push(item("ai-config", agent, "config.toml (not inspected)", codex, "high", "detected-only", "Config contents were not inspected; review locally.")); return; }
    const text = full.split("\n").filter(l => !l.trim().startsWith("#")).join("\n");
    const { names: servers, ambiguous } = tomlServerNames(text);
    const credNames = [...text.matchAll(/(?:env_key|bearer_token_env_var)\s*=\s*"([A-Za-z_][A-Za-z0-9_]*)"/g)].map(m => m[1]);
    if (ambiguous) {
      items.push(item("ai-mcp", agent, "Codex MCP servers (inline/ambiguous TOML)", codex, "high", "quarantine-file",
        "Inline or ambiguous TOML cannot be stripped per-server safely; whole config.toml quarantine/restore affects every server.", credNames));
    } else for (const name of servers) {
      const section = extractTomlServer(text, name) || "";
      const remote = /^\s*url\s*=/m.test(section);
      const it = item("ai-mcp", agent, name, codex, remote || credNames.length ? "high" : "medium", "strip-toml-sections",
        `Codex MCP server (${remote ? "remote HTTP" : "local stdio"} transport). Quarantine strips only this server's TOML sections, preserving unrelated config.`,
        credNames, [`mcp_servers.${name}`]);
      setJsonPath(it, ["mcp_servers", name]); items.push(it);
    }
    if (/approval_policy\s*=\s*"never"|sandbox_mode\s*=\s*"danger-full-access"|network_access\s*=\s*true/.test(text))
      items.push(item("ai-permission", agent, "approval/sandbox/network weakened (whole config.toml)", codex, "critical", "quarantine-file", "Codex approval, sandbox or network restrictions weakened. Whole-file quarantine/restore also affects every MCP server in this file."));
  };
  scanCodex(H(".codex", "config.toml"), "Codex");
  scanCodex(P(".codex", "config.toml"), "Codex (project)");
  scanDirItems(items, H(".agents", "skills"), "ai-skill", "Codex", "high", "Codex skill. Quarantine moves the directory.");
  scanDirItems(items, P(".agents", "skills"), "ai-skill", "Codex (project)", "high", "Project Codex skill. Quarantine moves the directory.");
  scanDirItems(items, P(".codex", "skills"), "ai-skill", "Codex (project)", "high", "Project Codex skill. Quarantine moves the directory.");
  scanMcpJson(items, H(".cursor", "mcp.json"), "Cursor", "cursor mcp");
  scanMcpJson(items, P(".cursor", "mcp.json"), "Cursor", "project cursor mcp");
  scanDirItems(items, H(".cursor", "extensions"), "ai-plugin", "Cursor", "medium", "Editor extension. Quarantine moves the directory.");
  scanMcpJson(items, H(".gemini", "settings.json"), "Gemini CLI", "gemini settings");
  scanDirItems(items, H(".gemini", "extensions"), "ai-plugin", "Gemini CLI", "high", "Gemini extension. Quarantine moves the directory.");
  scanMcpJson(items, P(".vscode", "mcp.json"), "VS Code", "vscode mcp");
  scanDirItems(items, H(".vscode", "extensions"), "ai-plugin", "VS Code", "medium", "Editor extension. Quarantine moves the directory.");
  scanMcpJson(items, H(".codeium", "windsurf", "mcp_config.json"), "Windsurf", "windsurf mcp");
  scanMcpJson(items, H(".config", "devin", "mcp_config.json"), "Devin Desktop", "devin mcp");
  scanMcpJson(items, H(".copilot", "mcp-config.json"), "VS Code Copilot", "copilot mcp");
  const vscodeUser = platform === "darwin" ? H("Library", "Application Support", "Code", "User", "mcp.json")
    : platform === "win32" ? H("AppData", "Roaming", "Code", "User", "mcp.json") : H(".config", "Code", "User", "mcp.json");
  scanMcpJson(items, vscodeUser, "VS Code", "user mcp");
  scanMcpJson(items, P(".gemini", "settings.json"), "Gemini CLI (project)", "project gemini settings");
  scanDirItems(items, H(".cursor", "skills"), "ai-skill", "Cursor", "high", "Cursor skill. Quarantine moves the directory.");
  scanDirItems(items, P(".github", "skills"), "ai-skill", "Copilot (project)", "high", "Project Copilot skill. Quarantine moves the directory.");
  scanDirItems(items, P(".github", "hooks"), "ai-hook", "Copilot (project)", "high", "Project hook config. Quarantine moves the file.", n => n.endsWith(".json"));
  for (const [file, agent] of [[H(".cursor", "hooks.json"), "Cursor"], [P(".cursor", "hooks.json"), "Cursor"], [H(".codex", "hooks.json"), "Codex"]] as const) {
    if (exists(file)) items.push(item("ai-hook", agent, "hooks.json", file, "high", "quarantine-file", "Hook commands run automatically on agent events. Quarantine moves the file."));
  }
  for (const file of [H(".cursor", "permissions.json"), H(".cursor", "cli-config.json")]) {
    if (exists(file) && /(\*|unrestricted)/.test(read(file))) items.push(item("ai-permission", "Cursor", path.basename(file), file, "high", "quarantine-file", "Cursor permission allowlist with wildcard/unrestricted entries."));
  }

  // --- Browser extensions (permissions + enabled state, not just presence) ---
  const chromeBases = platform === "darwin"
    ? [H("Library", "Application Support", "Google", "Chrome"), H("Library", "Application Support", "Microsoft Edge")]
    : platform === "win32"
    ? [H("AppData", "Local", "Google", "Chrome", "User Data"), H("AppData", "Local", "Microsoft", "Edge", "User Data")]
    : [H(".config", "google-chrome"), H(".config", "microsoft-edge"), H(".config", "chromium"),
       H(".config", "BraveSoftware", "Brave-Browser"), H(".config", "vivaldi"), H(".config", "opera"),
       H("snap", "chromium", "common", "chromium"), H(".var", "app", "org.chromium.Chromium", "config", "chromium"),
       H(".var", "app", "com.brave.Browser", "config", "BraveSoftware", "Brave-Browser")];
  const BROAD_PERMS = new Set(["<all_urls>", "*://*/*", "http://*/*", "https://*/*", "cookies", "webRequest", "webRequestBlocking", "debugger", "nativeMessaging", "tabs", "history", "clipboardRead"]);
  for (const base of chromeBases) for (const profile of list(base)) {
    if (!isDir(path.join(base, profile))) continue;
    if (/^(System Profile|Guest Profile|CertificateRevocation|OriginTrials|SSLErrorAssistant)$/.test(profile)) continue;
    const extDir = path.join(base, profile, "Extensions");
    // Enabled state from profile Preferences (extensions.settings.<id>.state: 1=enabled,0=disabled)
    const prefs = parseJson(path.join(base, profile, "Secure Preferences")) || parseJson(path.join(base, profile, "Preferences"));
    const settings = isObj(prefs?.extensions?.settings) ? prefs.extensions.settings : {};
    for (const id of list(extDir)) {
      if (id.startsWith(".")) continue;
      const dir = path.join(extDir, id);
      let perms: string[] = []; let extName = "";
      for (const ver of list(dir).reverse()) { const man = parseJson(path.join(dir, ver, "manifest.json"));
        if (isObj(man)) { perms = [...(Array.isArray(man.permissions) ? man.permissions : []), ...(Array.isArray(man.host_permissions) ? man.host_permissions : []),
          ...(Array.isArray(man.optional_permissions) ? man.optional_permissions : []),
          ...(Array.isArray(man.content_scripts) ? man.content_scripts.flatMap((c: any) => Array.isArray(c?.matches) ? c.matches : []) : [])].filter(x => typeof x === "string");
          if (typeof man.name === "string" && !man.name.startsWith("__MSG_")) extName = man.name; break; } }
      const broad = perms.filter(x => BROAD_PERMS.has(x));
      const state = settings[id]?.state;
      const enabled = state === undefined ? "enabled state unknown" : state === 1 ? "ENABLED" : "disabled";
      const risk: Risk = state === 0 ? "low" : broad.length ? "critical" : perms.length ? "high" : "medium";
      items.push(item("browser-extension", path.basename(base), extName ? `${extName} (${id})` : id, dir, risk, "quarantine-dir",
        `Browser extension ${enabled}${perms.length ? `; permissions: ${perms.slice(0, 12).join(", ")}` : "; permissions unreadable"}. Quarantine moves it; browser must be closed.`));
    }
  }
  const ffBase = platform === "darwin" ? H("Library", "Application Support", "Firefox", "Profiles") : platform === "win32" ? H("AppData", "Roaming", "Mozilla", "Firefox", "Profiles") : H(".mozilla", "firefox");
  for (const profile of list(ffBase)) { if (!isDir(path.join(ffBase,profile))) continue; const extDir = path.join(ffBase, profile, "extensions");
    const ffPrefs = parseJson(path.join(ffBase, profile, "extensions.json"));
    const ffState = new Map<string, boolean>();
    if (Array.isArray(ffPrefs?.addons)) for (const a of ffPrefs.addons) if (a?.id) ffState.set(String(a.id), a.active !== false && a.visible !== false);
    for (const f of list(extDir)) { if (f.startsWith(".")) continue;
      const id = f.replace(/\.xpi$/, ""); const active = ffState.get(id);
      items.push(item("browser-extension", "Firefox", f, path.join(extDir, f), active === false ? "low" : "high", "quarantine-file",
        `Firefox extension ${active === undefined ? "enabled state unknown" : active ? "ENABLED" : "disabled"}. Quarantine moves the file; browser must be closed.`)); } }

  // --- SSH ---
  const ssh = H(".ssh");
  for (const f of list(ssh)) {
    const p = path.join(ssh, f);
    if ((/^id_[A-Za-z0-9_-]+$/.test(f) && !f.endsWith(".pub")) || /\.(pem|key)$/.test(f)) items.push(item("ssh-key", "SSH", f, p, "critical", "quarantine-file", "SSH private key (contents never read into report). Quarantine moves it with restricted permissions; rotate/revoke on servers."));
    else if (f === "authorized_keys" || f === "authorized_keys2") { const n = read(p).split("\n").filter(l => l.trim() && !l.trim().startsWith("#")).length; if (n) items.push(item("ssh-authorized", "SSH", `${n} authorized key(s)`, p, "high", "quarantine-file", "Keys allowed to log in as you. Quarantine moves the file, disabling key login.")); }
    else if (f === "config") {
      const cfgText = read(p);
      if (/^\s*(ProxyCommand|LocalCommand|Match\s+exec)/im.test(cfgText))
        items.push(item("ssh-host", "SSH", "ProxyCommand/LocalCommand in config", p, "critical", "detected-only", "SSH config executes a local command on connect.", [], undefined, "Review the command; remove if unrecognised."));
      for (const m of cfgText.matchAll(/^\s*IdentityFile\s+(.+)$/gim)) {
        const idf = m[1].trim().replace(/^~(?=\/)/, home);
        if (exists(idf) && !within(ssh, idf)) items.push(item("ssh-key", "SSH", path.basename(idf), idf, "critical", "quarantine-file", "SSH private key referenced by IdentityFile outside ~/.ssh."));
      }
      const hosts = [...read(p).matchAll(/^\s*Host\s+(.+)$/gim)].flatMap(m => m[1].trim().split(/\s+/)).filter(h => h !== "*" && !h.startsWith("!")); if (hosts.length) items.push(item("ssh-host", "SSH", [...new Set(hosts)].join(", "), p, "medium", "detected-only", "Configured SSH hosts (names only).", [], undefined, "Review hosts; quarantine the config manually if unrecognised.")); }
  }

  // --- Cloud CLI credentials (names only; empty dirs are NOT critical) ---
  const dirHasFiles = (d: string, depth = 0): boolean => depth > 3 ? (probe.add(d, "Credential cache traversal exceeded depth limit"), false) : list(d).some(n => { const c = path.join(d, n); return isDir(c) ? dirHasFiles(c, depth + 1) : true; });
  const awsCred = H(".aws", "credentials");
  if (exists(awsCred) && read(awsCred).trim()) { const profiles = [...read(awsCred).matchAll(/^\[(.+)\]/gm)].map(m => m[1]); items.push(item("cloud-profile", "AWS", profiles.join(", ") || "default", awsCred, "critical", "quarantine-file", "AWS credentials file present (values never read into report). Quarantine moves it; rotate keys in IAM.")); }
  const awsConfig = H(".aws", "config");
  if (exists(awsConfig) && /sso_|credential_process|role_arn/.test(read(awsConfig)))
    items.push(item("cloud-profile", "AWS", "SSO/role config", awsConfig, "high", "quarantine-file", "AWS SSO/assume-role configuration. Quarantine moves it; revoke SSO sessions."));
  const awsSso = H(".aws", "sso", "cache");
  if (isDir(awsSso) && dirHasFiles(awsSso)) items.push(item("cloud-profile", "AWS", "SSO token cache", awsSso, "critical", "quarantine-dir", "Cached AWS SSO access tokens. Quarantine moves the cache; revoke sessions in IAM Identity Center."));
  const awsCliCache = H(".aws", "cli", "cache");
  if (isDir(awsCliCache) && dirHasFiles(awsCliCache)) items.push(item("cloud-profile", "AWS", "CLI credential cache", awsCliCache, "high", "quarantine-dir", "Cached temporary AWS credentials. Quarantine moves the cache."));
  const gcp = platform === "win32" ? H("AppData", "Roaming", "gcloud") : H(".config", "gcloud");
  if (isDir(gcp) && dirHasFiles(gcp)) items.push(item("cloud-profile", "GCP", "gcloud config", gcp, "critical", "quarantine-dir", "Google Cloud CLI credentials/config. Quarantine moves the directory; revoke sessions in Google account."));
  const azure = H(".azure");
  const azureCredFiles = ["accessTokens.json", "msal_token_cache.json", "azureProfile.json", "clouds.config"].filter(f => exists(path.join(azure, f)) && read(path.join(azure, f)).trim().length > 2);
  if (azureCredFiles.length) items.push(item("cloud-profile", "Azure", `azure credentials (${azureCredFiles.join(", ")})`, azure, "critical", "quarantine-dir", "Azure CLI credential files present. Quarantine moves the directory; revoke sessions in Entra ID."));
  if (exists(H(".kube", "config")) && read(H(".kube", "config")).trim()) items.push(item("cloud-profile", "Kubernetes", "kubeconfig", H(".kube", "config"), "critical", "quarantine-file", "Kubernetes cluster credentials. Quarantine moves it; rotate cluster credentials."));

  // --- Git + registries (actual credential material, not keyword presence) ---
  const gitconfig = H(".gitconfig");
  const gitHelper = read(gitconfig).split("\n").filter(l => !l.trim().startsWith("#") && !l.trim().startsWith(";"))
    .map(l => l.match(/^\s*helper\s*=\s*(.+)$/)).find(Boolean)?.[1]?.trim();
  if (gitHelper) items.push(item("git-credential", "Git", `credential helper: ${safeLabel(gitHelper)}`, gitconfig, "high", "detected-only", "Git stores/retrieves credentials via this helper (OS keychain or plaintext store).", [], undefined, "Review stored credentials in the helper/keychain; rotate tokens on host."));
  if (exists(H(".git-credentials")) && read(H(".git-credentials")).trim()) items.push(item("git-credential", "Git", ".git-credentials (plaintext store)", H(".git-credentials"), "critical", "quarantine-file", "Plaintext stored git credentials. Quarantine moves it; rotate every token inside via provider."));
  const literalSecret = (v: string) => !!v && !/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(v.trim()) && !/^(true|false)$/i.test(v.trim());
  const npmrc = H(".npmrc");
  if (exists(npmrc)) { const m = [...read(npmrc).matchAll(/(_authToken|_auth|_password)\s*=\s*(\S+)/g)].filter(x => literalSecret(x[2]));
    if (m.length) items.push(item("registry-token", "npm", ".npmrc", npmrc, "critical", "quarantine-file", "npm registry credential present (value never printed; always-auth/placeholder references are not flagged). Quarantine moves file; revoke token at registry.")); }
  const pypirc = H(".pypirc");
  if (exists(pypirc) && /^\s*password\s*=\s*\S+/m.test(read(pypirc))) items.push(item("registry-token", "PyPI", ".pypirc", pypirc, "critical", "quarantine-file", "PyPI password/token present (value never printed). Quarantine moves file; revoke token at PyPI."));
  const dockerCfg = H(".docker", "config.json");
  if (exists(dockerCfg)) { const j = parseJson(dockerCfg);
    const auths = isObj(j?.auths) ? Object.entries<any>(j.auths).filter(([, v]) => v && (v.auth || v.identitytoken)) : [];
    if (auths.length) items.push(item("registry-token", "Docker registry", `.docker/config.json (${auths.length} registry auth(s))`, dockerCfg, "critical", "quarantine-file", "Docker registry credentials present (values never printed). Quarantine moves file; revoke tokens at registries."));
    const store = j?.credsStore || (isObj(j?.credHelpers) ? Object.values(j.credHelpers)[0] : undefined);
    if (store) items.push(item("registry-token", "Docker credential store", `credential helper: ${safeLabel(String(store))}`, dockerCfg, "high", "detected-only", "Docker credentials live in an external credential store/helper, not in this file. Quarantining the config does not remove stored credentials.", [], undefined, "List/erase entries via the credential helper; rotate registry tokens."));
  }

  // --- Env / dotfile secret references (names only, detected-only) ---
  for (const f of [".env", ".env.local", ".bashrc", ".zshrc", ".profile", ".bash_profile"]) {
    for (const p of [H(f), P(f)]) {
      if (!exists(p)) continue;
      const names = read(p).split("\n").filter(l => !l.trim().startsWith("#"))
        .flatMap(l => [...l.matchAll(/(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{2,})\s*=/g)].map(m => m[1])).filter(n => SECRET_NAME.test(n));
      if (names.length) items.push(item("env-secret", "Shell/dotfiles", f, p, "high", "detected-only", "Secret-bearing variables referenced (names only, values never read into report).", names, undefined, "Rotate each named credential at its provider; then update the file."));
    }
  }

  // --- Scheduled / startup (installed schedules, not just ~/.crontab) ---
  if (platform === "linux") scanDirItems(items, H(".config", "systemd", "user"), "scheduled", "systemd user", "high", "User service/timer: runs automatically. Quarantine moves the unit; run systemctl --user daemon-reload after.",
    n => /\.(service|timer|socket|path|target|mount|automount)$/.test(n));
  if (platform === "darwin") scanDirItems(items, H("Library", "LaunchAgents"), "scheduled", "launchd", "high", "LaunchAgent: runs at login. Quarantine moves the plist; log out/in or launchctl unload.", n => n.endsWith(".plist"));
  if (platform === "win32") scanDirItems(items, H("AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"), "scheduled", "Windows Startup", "high", "Startup item: runs at login. Quarantine moves it.");
  const crontab = H(".crontab");
  if (exists(crontab) && read(crontab).trim()) items.push(item("scheduled", "cron", ".crontab", crontab, "high", "quarantine-file", "Scheduled commands. Quarantine moves the file."));
  if (opts.crontab && opts.crontab.split("\n").some(l => l.trim() && !l.trim().startsWith("#")))
    items.push(item("scheduled", "cron", "installed user crontab", "crontab -l", "high", "detected-only", "Installed crontab entries exist (command lines never printed).", [], undefined, "Review with crontab -l; remove entries with crontab -e. Never edited automatically."));
  for (const dir of opts.cronDirs || []) for (const f of list(dir)) {
    if (f.startsWith(".")) continue;
    items.push(item("scheduled", "cron", f, path.join(dir, f), "medium", "detected-only", "System cron schedule file (may run as root/other users).", [], undefined, "Review with your administrator; never moved automatically."));
  }

  // --- VPN profiles ---
  scanDirItems(items, H(".config", "openvpn"), "vpn", "OpenVPN", "medium", "VPN profile/config. Quarantine moves it.", n => /\.(ovpn|conf)$/.test(n));
  scanDirItems(items, H(".config", "wireguard"), "vpn", "WireGuard", "high", "WireGuard config may contain private keys (never printed). Quarantine moves it; rotate keys.", n => n.endsWith(".conf"));

  // --- Env-var root overrides + git execution surface + wider env files ---
  const env0 = opts.env || {};
  if (env0.AWS_SHARED_CREDENTIALS_FILE && exists(path.resolve(env0.AWS_SHARED_CREDENTIALS_FILE)))
    items.push(item("cloud-profile", "AWS", "credentials (AWS_SHARED_CREDENTIALS_FILE)", path.resolve(env0.AWS_SHARED_CREDENTIALS_FILE), "critical", "quarantine-file", "AWS credentials at env-override location."));
  if (env0.KUBECONFIG) for (const kc of env0.KUBECONFIG.split(path.delimiter)) if (kc && exists(path.resolve(kc)))
    items.push(item("cloud-profile", "Kubernetes", "kubeconfig (KUBECONFIG)", path.resolve(kc), "critical", "quarantine-file", "Kubeconfig at env-override location."));
  if (env0.DOCKER_CONFIG && exists(path.join(path.resolve(env0.DOCKER_CONFIG), "config.json")))
    items.push(item("registry-token", "Docker registry", "config.json (DOCKER_CONFIG)", path.join(path.resolve(env0.DOCKER_CONFIG), "config.json"), "high", "quarantine-file", "Docker config at env-override location; may contain registry auth."));
  for (const [file, label] of [[H(".config", "git", "config"), "XDG git config"], [P(".git", "config"), "project git config"]] as const) {
    const txt = read(file);
    if (/^\s*(sshCommand|fsmonitor|hooksPath)\s*=/m.test(txt))
      items.push(item("git-credential", "Git", `${label}: command execution configured`, file, "critical", "detected-only",
        "Git config sets sshCommand/fsmonitor/hooksPath — code execution on git operations.", [], undefined, "Review the configured command/path; remove if unrecognised."));
    else if (/^\s*helper\s*=/m.test(txt))
      items.push(item("git-credential", "Git", `${label}: credential helper`, file, "high", "detected-only", "Git credential helper configured.", [], undefined, "Review stored credentials; rotate tokens."));
  }
  for (const nf of [".netrc", "_netrc"]) if (exists(H(nf)) && read(H(nf)).trim())
    items.push(item("git-credential", "netrc", nf, H(nf), "critical", "quarantine-file", "Plaintext machine credentials in netrc. Quarantine moves it; rotate passwords."));
  for (const dir of [home, project]) for (const f of list(dir)) {
    if (/^\.env(\..+)?$/.test(f) && !/\.(example|sample|template)$/.test(f) && f !== ".env") {
      const p = path.join(dir, f);
      const names = read(p).split("\n").filter(l => !l.trim().startsWith("#"))
        .flatMap(l => [...l.matchAll(/(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{2,})\s*=/g)].map(m => m[1])).filter(n => SECRET_NAME.test(n));
      if (names.length) items.push(item("env-secret", "Shell/dotfiles", f, p, "high", "detected-only", "Secret-bearing variables referenced (names only).", names, undefined, "Rotate each named credential at its provider."));
    }
  }
  if (exists(P(".envrc"))) items.push(item("env-secret", "direnv", ".envrc", P(".envrc"), "high", "detected-only", "direnv file executes on directory entry.", [], undefined, "Review before allowing direnv."));
  if (platform === "linux") scanDirItems(items, H(".config", "autostart"), "scheduled", "XDG autostart", "high", "Autostart entry runs at login. Quarantine moves it.", n => n.endsWith(".desktop"));
  for (const [dir, label] of [[H(".local", "share", "pipx", "venvs"), "pipx"], [H(".local", "bin"), "local bin"], [H("go", "bin"), "go bin"],
      [H("AppData", "Roaming", "npm", "node_modules"), "npm global (win)"]] as const)
    for (const name of list(dir)) if (!name.startsWith(".")) items.push(item("global-tool", label, name, path.join(dir, name), "low", "detected-only", "Globally installed tool. Review provenance.", [], undefined, "Uninstall via its package manager if unrecognised."));

  // --- Indirect credential stores + env-override config roots ---
  const env = opts.env || {};
  const indirect: [string, string, string, Risk][] = [
    [H(".codex", "auth.json"), "Codex", "auth.json (stored tokens)", "critical"],
    [H(".claude", ".credentials.json"), "Claude Code", "stored OAuth credentials", "critical"],
    [H(".config", "gh", "hosts.yml"), "GitHub CLI", "hosts.yml (stored token/helper)", "critical"],
    [H(".config", "gcloud", "application_default_credentials.json"), "GCP", "ADC credentials", "critical"],
    [H("Library", "Keychains", "login.keychain-db"), "macOS Keychain", "login keychain (detected-only; OS-managed)", "high"],
  ];
  for (const [file, agent, name, risk] of indirect) if (exists(file))
    items.push(item("credential-store", agent, name, file, risk, agent === "macOS Keychain" ? "detected-only" : "quarantine-file",
      "Indirect credential store (contents never printed). Quarantine moves the file; revoke tokens at provider. Keychain entries must be managed in Keychain Access.",
      [], undefined, agent === "macOS Keychain" ? "Review in Keychain Access; never move the keychain database." : undefined));
  for (const settings of [H(".claude", "settings.json"), P(".claude", "settings.json"), P(".claude", "settings.local.json")]) {
    const j = parseJson(settings);
    if (j?.apiKeyHelper) items.push(item("credential-store", "Claude Code", "apiKeyHelper command configured", settings, "high", "detected-only",
      "A helper command supplies API keys at runtime (command redacted).", [], undefined, "Review the helper script and where it fetches keys from."));
  }
  // Env overrides redirect config roots — inventory those too, or scan is blind.
  if (env.CODEX_HOME) scanCodex(path.join(path.resolve(env.CODEX_HOME), "config.toml"), "Codex (CODEX_HOME)");
  if (env.CLAUDE_CONFIG_DIR) { scanMcpJson(items, path.join(path.resolve(env.CLAUDE_CONFIG_DIR), "settings.json"), "Claude Code (CLAUDE_CONFIG_DIR)", "env settings");
    scanDirItems(items, path.join(path.resolve(env.CLAUDE_CONFIG_DIR), "skills"), "ai-skill", "Claude Code (CLAUDE_CONFIG_DIR)", "high", "Skill under CLAUDE_CONFIG_DIR."); }
  if (env.XDG_CONFIG_HOME) scanMcpJson(items, path.join(path.resolve(env.XDG_CONFIG_HOME), "Claude", "claude_desktop_config.json"), "Claude Desktop (XDG)", "xdg desktop config");
  scanDirItems(items, H(".codex", "rules"), "ai-permission", "Codex execpolicy", "high", "Execpolicy rules govern command approval. Quarantine moves the rule file.", n => n.endsWith(".rules"));
  scanDirItems(items, P(".codex", "rules"), "ai-permission", "Codex execpolicy (project)", "high", "Project execpolicy rules. Quarantine moves the rule file.", n => n.endsWith(".rules"));
  // Side-channel copies: backups/history often hold the same secrets as live config.
  for (const dir of [home, H(".claude"), H(".codex"), H(".ssh"), H(".aws"), project]) for (const f of list(dir)) {
    if (/\.(bak|orig|save|swp|old)$/.test(f) || f === ".env.bak")
      items.push(item("side-channel", "Backup copy", f, path.join(dir, f), "high", "quarantine-file", "Backup/editor copy may contain the same credentials as live config (contents never printed)."));
  }
  for (const hist of [".bash_history", ".zsh_history", ".python_history"]) {
    const p = H(hist); if (!exists(p)) continue;
    const names = [...read(p).matchAll(/([A-Za-z_][A-Za-z0-9_]{2,})\s*=/g)].map(m => m[1]).filter(n => SECRET_NAME.test(n));
    if (names.length) items.push(item("side-channel", "Shell history", hist, p, "high", "detected-only",
      "Shell history references secret-bearing variables (names only).", names, undefined, "Rotate named credentials, then clear history entries."));
  }

  // --- Docker (detected-only unless fixture text supplied) ---
  if (opts.docker) for (const line of opts.docker.split("\n").filter(Boolean)) {
    const risky = /docker\.sock|--privileged|\/:\/|\/home|\/etc/.test(line);
    items.push(item("docker", "Docker", `container ${safeLabel(line)}`, "docker ps", risky ? "critical" : "medium", "detected-only", risky ? "Container with host mount/socket/privileged flag: host-equivalent access. Command line redacted." : "Running container. Command line redacted.", [], undefined, "Stop it yourself with docker stop (never done automatically); quarantine does not stop containers."));
  }
  // --- Processes (list only) ---
  if (opts.processes) for (const line of opts.processes.split("\n").filter(Boolean)) {
    const agentName = (line.match(/(claude|codex|cursor|gemini|windsurf|mcp)/i) || [])[1];
    const pid = (line.trim().match(/^(\d+)\b/) || [])[1];
    if (agentName) items.push(item("process", "Running", `${agentName.toLowerCase()}${pid ? ` pid ${pid}` : ""}`, "ps", "medium", "detected-only", "Agent/MCP-looking process running (command line redacted; it may contain secrets). Never killed automatically.", [], undefined, "Stop it manually; moving config does not stop a running process."));
  }
  // --- Global tools (detected-only) ---
  for (const [dir, label] of [[H(".npm-global", "lib", "node_modules"), "npm global"], [H(".local", "pipx", "venvs"), "pipx"], [H(".cargo", "bin"), "cargo"]] as const)
    for (const name of list(dir)) items.push(item("global-tool", label, name, path.join(dir, name), "low", "detected-only", "Globally installed tool. Review provenance.", [], undefined, "Uninstall via its package manager if unrecognised."));

  // Dedupe (home==project and overlapping roots otherwise double-count and
  // double-quarantine), keeping the highest-risk copy.
  const deduped = new Map<string, Item>();
  for (const it of items) {
    const k = JSON.stringify([it.category,it.agent,it.name,it.location,it.action,it.jsonPath || [],it.selectorHash || "",it.identityHash || ""]);
    const prev = deduped.get(k);
    if (!prev || RISK_RANK[it.risk] > RISK_RANK[prev.risk]) deduped.set(k, it);
  }
  items.length = 0; items.push(...deduped.values());
  // Skill/plugin content scan before counting.
  for (const it of items) if ((it.category === "ai-skill" || it.category === "ai-plugin") && path.isAbsolute(it.location) && isDir(it.location)) {
    const s = scanSkillContent(it.location);
    if (s.truncated) probe.add(it.location, "Skill/plugin content inspection incomplete (read, traversal or size limit)");
    if (s.findings.length) { it.detail = redactText(`${it.detail} Content risk scan: ${s.findings.join("; ")}.`);
      if (RISK_RANK[s.risk] > RISK_RANK[it.risk]) { it.risk = s.risk; it.score = { critical: 40, high: 25, medium: 12, low: 4 }[s.risk]; } }
  }
  // Hash-bound identities for quarantinable entries. Unhashable/unsafe paths
  // remain visible but cannot be automatically quarantined.
  for (const it of items) {
    if(it.action!=="detected-only"&&(!path.isAbsolute(it.location)||![home,project].some(r=>within(r,it.location)))) {it.action="detected-only";it.manual="Location outside nominated roots; review manually.";probe.add(it.location,"Location outside nominated roots; automatic quarantine refused.");}
    if (it.action!=="detected-only") {
      try { it.id=itemIdentity(it,capture(it.location)); }
      catch { probe.add(it.location,"Exact content identity unavailable or unsafe"); it.action="detected-only";it.detail+=" Exact local content identity unavailable; automatic quarantine refused.";it.manual="Inspect this location manually, only if authorized.";it.id=itemIdentity(it); }
    } else it.id=itemIdentity(it);
  }
  annotateScopes(items);
  const riskCounts: Record<Risk, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  const counts: Record<string, number> = {};
  for (const it of items) { riskCounts[it.risk]++; counts[it.category] = (counts[it.category] || 0) + 1; }
  const credNames = [...new Set(items.flatMap(i => i.credentialNames))].sort();
  const rotationChecklist = [
    ...credNames.map(n => `Rotate/revoke credential ${n} at its provider (value was never printed).`),
    ...(counts["ssh-key"] ? ["Remove quarantined SSH public keys from servers' authorized_keys and issue fresh keys."] : []),
    ...(counts["cloud-profile"] ? ["Revoke cloud CLI sessions/tokens (AWS IAM, Google account, Entra ID) and re-login with MFA."] : []),
    ...(counts["registry-token"] ? ["Revoke npm/PyPI/Docker registry tokens and issue scoped replacements."] : []),
    ...(counts["browser-extension"] ? ["Review browser extension permissions; change passwords for sessions extensions could read."] : []),
    "Re-enable items one by one with restore --only <id>, verifying each is recognised and needed.",
  ];
  const nowMs = Date.now();
  for (const it of items) {
    try { if(!path.isAbsolute(it.location))continue; const st = safeLstat(it.location); it.lastModified = st.mtime.toISOString();
      const ageDays = Math.floor((nowMs - st.mtimeMs) / 86400000);
      if (ageDays >= 180) it.staleHint = `not modified in ${ageDays} days (mtime evidence only — not proof of non-use; review before removing)`;
    } catch {}
  }
  const finalVerdict = riskCounts.critical ? "CRITICAL-EXPOSURE" : riskCounts.high ? "HIGH-EXPOSURE" : probe.gaps.size ? "INCOMPLETE-SCAN" : items.length ? "REVIEW" : "CLEAN";
  // inputHashes intentionally empty: publishing SHA-256 of credential files is a
  // fingerprint/guessing oracle. Hashes live only in the private manifest.
  return { generatedAt: new Date().toISOString(), home, project, verdict: finalVerdict, counts, riskCounts, hygieneScore: hygieneScore(riskCounts), items, rotationChecklist, inputHashes: hashes, disclaimer: DISCLAIMER, coverageGaps: [...probe.gaps.values()] };
}

export function quarantineDir(home: string) { return path.join(home, ".access-quarantine", "quarantine"); }

// --- Atomic private writes, identity + hash verification ---
function fsyncDir(dir: string) { try { const fd = fs.openSync(dir, "r"); fs.fsyncSync(fd); fs.closeSync(fd); } catch {} }
function writeAtomic(file:string,data:string,mode=0o600,expected?:Capture|null) {
  assertNoSymlinkAncestors(file);
  const tmp=`${file}.tmp-${process.pid}-${randomUUID()}`;
  const flags=fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|(fs.constants.O_NOFOLLOW||0);
  const fd=fs.openSync(tmp,flags,mode);
  try {fs.fchmodSync(fd,mode);fs.writeFileSync(fd,data);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  try {
    assertNoSymlinkAncestors(file);
    if(expected===null){fs.linkSync(tmp,file);fs.unlinkSync(tmp);}
    else {if(expected)verifyUnchanged(file,expected,"Destination");fs.renameSync(tmp,file);}
    fsyncDir(path.dirname(file));
  }catch(e){try{fs.unlinkSync(tmp);}catch{}throw e;}
}
/** Create/validate a private dir chain: refuse symlinked components (planted-link attack). */
function ensurePrivateDir(dir: string) {
  const abs = path.resolve(dir);
  let cur: string = path.parse(abs).root;
  for (const part of abs.split(path.sep).filter(Boolean)) {
    cur = path.join(cur, part);
    if (exists(cur) && (isLink(cur) || !isDir(cur)))
      throw new Error(`Refusing: ${cur} is not a real directory (symlink/non-dir in quarantine path).`);
  }
  fs.mkdirSync(abs, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(abs, 0o700); } catch {}
}
type Kind="file"|"dir"|"symlink";
type Capture={kind:Kind;mode:number;identity:{dev:number;ino:number};hash:string};
function kindOf(p:string):Kind {
  const st=safeLstat(p);
  if(st.isSymbolicLink())return "symlink";
  if(st.isDirectory())return "dir";
  if(st.isFile())return "file";
  throw new Error("Unsupported non-regular path; refusing to read/hash.");
}
const MAX_HASH_BYTES=256*1024*1024;
const MAX_HASH_ENTRIES=20000;
type HashBudget={bytes:number;entries:number;depth:number};
function hashFile(p:string,budget:HashBudget={bytes:0,entries:0,depth:0}):string {
  const before=safeLstat(p);
  if(!before.isFile() || before.size+budget.bytes>MAX_HASH_BYTES)throw new Error("Unsupported or oversized file; refusing to hash.");
  const fd=fs.openSync(p,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0)|(fs.constants.O_NONBLOCK||0));
  const h=createHash("sha256");
  try {
    const opened=fs.fstatSync(fd);
    if(!opened.isFile() || !sameStat(before,opened))throw new Error("File changed before hash.");
    const buf=Buffer.alloc(65536);let n;
    while((n=fs.readSync(fd,buf,0,buf.length,null))>0){budget.bytes+=n;if(budget.bytes>MAX_HASH_BYTES)throw new Error("Hash byte limit exceeded.");h.update(buf.subarray(0,n));}
    if(!sameStat(opened,fs.fstatSync(fd)) || !sameStat(opened,safeLstat(p)))throw new Error("File changed during hash.");
  }finally{fs.closeSync(fd);}
  return h.digest("hex");
}
function hashPath(p:string,budget:HashBudget={bytes:0,entries:0,depth:0}):string {
  const before=safeLstat(p);const k=kindOf(p);
  if(++budget.entries>MAX_HASH_ENTRIES)throw new Error("Tree entry limit exceeded.");
  if(k==="symlink"){const link=fs.readlinkSync(p);if(!sameStat(before,safeLstat(p)))throw new Error("Symlink identity changed.");return sha256(JSON.stringify(["symlink",link]));}
  if(k==="file")return hashFile(p,budget);
  // Keep v1.3's flat relative-path hash format, so old directory manifests
  // remain restorable under the stronger bounded/no-follow implementation.
  const entries:string[]=[];
  const walk=(d:string,rel:string,depth:number)=>{
    if(depth>64)throw new Error("Tree nesting limit exceeded.");
    const ds=safeLstat(d);
    for(const n of fs.readdirSync(d).sort()){
      const c=path.join(d,n),r=rel?`${rel}/${n}`:n,cs=safeLstat(c),ck=kindOf(c);
      if(ck==="dir"){
        if(++budget.entries>MAX_HASH_ENTRIES)throw new Error("Tree entry limit exceeded.");
        entries.push(JSON.stringify([r,ck,cs.mode&0o7777,""]));walk(c,r,depth+1);
      }else entries.push(JSON.stringify([r,ck,cs.mode&0o7777,hashPath(c,budget)]));
      if(!sameStat(cs,safeLstat(c)))throw new Error("Tree entry changed during hash.");
    }
    if(!sameStat(ds,safeLstat(d)))throw new Error("Directory changed during hash.");
  };
  walk(p,"",0);
  if(!sameStat(before,safeLstat(p)))throw new Error("Directory changed during hash.");
  return sha256(entries.join("\n"));
}
function capture(p:string):Capture {
 const before=safeLstat(p),kind=kindOf(p),hash=hashPath(p);
 if(!sameStat(before,safeLstat(p)))throw new Error("Path changed during capture.");
 return {kind,mode:before.mode&0o7777,identity:{dev:before.dev,ino:before.ino},hash};
}
function itemIdentity(it:Item,cap?:Capture):string {
 const fingerprint=cap?JSON.stringify([cap.kind,cap.mode,cap.identity.dev,cap.identity.ino,cap.hash]):"detected";
 return `${it.category}-${sha256(JSON.stringify([it.category,it.agent,it.name,it.location,it.action,it.jsonPath||[],(it as any).selectorHash||"",(it as any).identityHash||"",fingerprint])).slice(0,24)}`;
}
function verifyUnchanged(p:string,cap:Capture,what:string) {
 let now:Capture;
 try{now=capture(p);}catch{throw new Error(`${what} vanished or became unsafe before action; failing closed.`);}
 if(now.kind!==cap.kind||now.mode!==cap.mode||now.identity.dev!==cap.identity.dev||now.identity.ino!==cap.identity.ino||now.hash!==cap.hash)throw new Error(`${what} changed since journal was written; failing closed, nothing done to it.`);
}
function moveVerified(src:string,dst:string,cap:Capture) {
  assertNoSymlinkAncestors(src);assertNoSymlinkAncestors(dst);
  verifyUnchanged(src,cap,"Move source");
  if(exists(dst))throw new Error("Destination already exists; refusing overwrite.");
  try {
    if(cap.kind==="file"){
      fs.linkSync(src,dst);
      const linked=capture(dst);
      if(linked.identity.dev!==cap.identity.dev||linked.identity.ino!==cap.identity.ino||linked.hash!==cap.hash)throw new Error("Linked backup mismatch; source retained.");
      verifyUnchanged(src,cap,"Move source");
      assertNoSymlinkAncestors(src);fs.unlinkSync(src);
    }else if(cap.kind==="symlink"){
      const target=fs.readlinkSync(src);fs.symlinkSync(target,dst);
      if(hashPath(dst)!==cap.hash)throw new Error("Link backup mismatch; source retained.");
      verifyUnchanged(src,cap,"Move source");assertNoSymlinkAncestors(src);fs.unlinkSync(src);
    }else{
      // Portable Node rename does not offer an atomic no-overwrite directory
      // primitive. Reserve the target name with an empty directory, then verify
      // source identity immediately before rename. Unexpected target children
      // cause the native rename to fail. Same-UID races remain out of scope.
      fs.mkdirSync(dst,{mode:0o700});
      verifyUnchanged(src,cap,"Move source");
      assertNoSymlinkAncestors(src);assertNoSymlinkAncestors(dst);
      fs.renameSync(src,dst);
    }
  }catch(e:any){
    // Hard-link may be unavailable across volumes; directory rename may have
    // created a reservation. Do not attempt cleanup/copy on uncertain state,
    // since the operation cannot promise an atomic cross-volume move.
    if(e.code==="EXDEV"||e.code==="EPERM")throw new Error("Cross-volume or unsupported move refused; source retained, review any backup reservation.");
    throw e;
  }
  assertNoSymlinkAncestors(dst);
  if(hashPath(dst)!==cap.hash)throw new Error("Post-move hash mismatch; review source and backup.");
  if(cap.kind!=="symlink")try{fs.chmodSync(dst,cap.mode);}catch{}
}
const deepEqual = (a: any, b: any) => JSON.stringify(a) === JSON.stringify(b);
function jsonPathOf(it: Item): string[] {
  return it.jsonPath || (it.jsonKeys?.[0] === "hooks" ? ["hooks"] : it.jsonKeys?.[0] === "permissions.allow" ? ["permissions", "allow"]
    : it.jsonKeys?.[0] === "permissions.defaultMode" ? ["permissions", "defaultMode"] : ["mcpServers", it.name]);
}
function assertSafeJsonPath(jp: string[]) {
  if (!jp.length || jp.some(s => typeof s !== "string" || DANGEROUS_KEYS.has(s))) throw new Error("Unsafe JSON path in manifest; refusing (prototype-pollution guard).");
}
function getPath(j: any, jp: string[]): unknown { let cur = j; for (const s of jp) { if (!isObj(cur) && !Array.isArray(cur)) return undefined; cur = cur[s]; } return cur; }
function extractFragment(j: any, it: Item): unknown {
  const jp = jsonPathOf(it); assertSafeJsonPath(jp);
  if (isPermissionAllowPath(jp)) return permissionArray(j,jp).filter((x: unknown) => permissionSelectorMatches(x,it));
  return getPath(j, jp);
}
function stripFragment(j: any, it: Item) {
  const jp = jsonPathOf(it); assertSafeJsonPath(jp);
  if (isPermissionAllowPath(jp)) {
    const target = jp.length === 1 ? j : j.permissions;
    if (isObj(target) && Array.isArray(target.allow)) target.allow = target.allow.filter((x: unknown) => !permissionSelectorMatches(x,it));
    return;
  }
  let cur = j; for (const s of jp.slice(0, -1)) { if (!isObj(cur)) return; cur = cur[s]; }
  if (isObj(cur)) delete cur[jp[jp.length - 1]];
}
/** Per-key merge into current JSON. Fragment comes from the verified backup, never the manifest. */
function mergeFragment(j: any, mi: ManifestItem, frag: unknown) {
  const jp = jsonPathOf(mi); assertSafeJsonPath(jp);
  if (frag === undefined) throw new Error(`Fragment for ${mi.id} not found in verified backup; refusing restore.`);
  if (isPermissionAllowPath(jp)) {
    if (jp.length!==1) {
      if(Object.hasOwn(j,"permissions")&&!isObj(j.permissions))throw new Error("Conflict: permissions changed type; preserving current value.");
      j.permissions=j.permissions??{};
    }
    const target=jp.length===1?j:j.permissions;
    if(Object.hasOwn(target,"allow")&&!Array.isArray(target.allow))throw new Error("Conflict: permission allowlist changed type; preserving current value.");
    if(!Array.isArray(frag)||frag.length===0)throw new Error("Exact allowlist fragment not found in verified backup; manual review required.");
    const cur:string[]=target.allow??[];
    target.allow=[...cur,...(frag as string[]).filter(x=>!cur.includes(x))];return;
  }
  if (jp.join("/") === "hooks") {
    if(Object.hasOwnProperty.call(j,"hooks")&&!isObj(j.hooks))throw new Error("Conflict: hooks changed type; preserving current value.");
    j.hooks=j.hooks??{};
    for (const [k, v] of Object.entries<any>(frag as any)) {
      if (DANGEROUS_KEYS.has(k)) throw new Error("Unsafe hooks key in backup; refusing.");
      if (k in j.hooks && !deepEqual(j.hooks[k], v)) throw new Error(`Conflict: hooks.${k} changed since quarantine; preserving current value.`);
      j.hooks[k] = v;
    } return;
  }
  let cur = j;
  for (const s of jp.slice(0,-1)) {
    if(Object.hasOwnProperty.call(cur,s)&&!isObj(cur[s]))throw new Error("Conflict: ancestor changed type; preserving current value.");
    if(!Object.hasOwnProperty.call(cur,s))cur[s]={};cur=cur[s];
  }
  const last = jp[jp.length - 1];
  if (last in cur && !deepEqual(cur[last], frag)) throw new Error(`Conflict: ${jp.join(".")} was re-added with different content; preserving current value.`);
  cur[last] = frag;
}
const within = (root: string, p: string) => { const r = path.resolve(root), x = path.resolve(p); return x === r || x.startsWith(r + path.sep); };

export function panic(report: Report, opts: { apply?: boolean; only?: string[]; all?: boolean; now?: string } = {}): { manifest: Manifest; dryRun: boolean; planned: Item[] } {
  if (opts.only?.length) { const known = new Set(report.items.map(i => i.id)); const bad = opts.only.filter(id => !known.has(id));
    if (bad.length) throw new Error(`Unknown or stale item id(s): ${bad.join(", ")}. Ids are bound to exact file content — re-run scan and use the current id. Nothing changed.`); }
  annotateScopes(report.items);
  if(opts.apply&&opts.all&&report.coverageGaps?.length)throw new Error("Inspection coverage incomplete; blanket apply refused. Review gaps and select verified items individually.");
  if(opts.apply&&opts.only?.some(id=>report.items.some(i=>i.id===id&&i.action==="detected-only")))throw new Error("Selected item(s) are detected-only and cannot be quarantined; nothing changed.");
  let planned = report.items.filter(i => i.action !== "detected-only" && (!opts.only?.length || opts.only.includes(i.id)));
  // Whole-file moves affect every item sharing that file: expand selection so the
  // manifest honestly names everything quarantined (e.g. Codex config.toml).
  if (opts.only?.length) {
    const moveLocs = new Set(planned.filter(i => !i.action.startsWith("strip-")).map(i => i.location));
    planned = report.items.filter(i => i.action !== "detected-only" && (opts.only!.includes(i.id) || moveLocs.has(i.location)));
  }
  if (opts.only?.length && !planned.length) throw new Error("Selected item(s) are detected-only and cannot be quarantined; nothing changed.");
  const overlapping = planned.filter(i => i.action === "quarantine-dir" && i.scopeIncludes?.length);
  const overlapWarning = overlapping.length
    ? "Directory move includes separately reported descendants: " + overlapping.map(i=>i.id+" contains "+i.scopeIncludes!.join(",")).join("; ") + ". Review/remove child scopes first and re-scan; overlapping move refused."
    : "";
  if (opts.apply && overlapWarning) throw new Error(overlapWarning);
  const home = path.resolve(report.home); const project = path.resolve(report.project || home);
  if(hiddenPath(home)||hiddenPath(project))throw new Error("Recorded root contains a privacy-sensitive identifier; refusing.");
  for(const root of [home,project])if(!safeLstat(root).isDirectory())throw new Error("Unsafe or missing recorded root; refusing.");
  const stamp = (opts.now || new Date().toISOString()).replace(/[:.]/g, "-");
  if(!/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(stamp))throw new Error("Invalid quarantine timestamp.");
  const manifest: Manifest = { id: stamp, createdAt: new Date().toISOString(), home, project, roots: [home, project], items: [], audit: [], status: "planned", disclaimer: report.disclaimer || DISCLAIMER };
  if (!opts.apply) { manifest.items = planned.map(i => ({ ...i, status: "planned" as ItemStatus })); manifest.audit.push("dry-run: nothing changed"); if (overlapWarning) manifest.audit.push(overlapWarning); return { manifest, dryRun: true, planned }; }
  if (!opts.all && !opts.only?.length) throw new Error("Refusing to apply without --all or --only <id>.");
  if (!planned.length) throw new Error("Nothing quarantinable in this scan; refusing to create an empty quarantine.");
  const base = quarantineDir(home);
  ensurePrivateDir(path.dirname(base)); ensurePrivateDir(base);
  let dir = path.join(base, stamp); let suffix = 0;
  while (true) { try { fs.mkdirSync(dir, { mode: 0o700 }); break; } catch (e: any) {
    if (e.code !== "EEXIST" || ++suffix > 99) throw e; dir = path.join(base, `${stamp}-${suffix}`); } }
  manifest.id = path.basename(dir);
  try { fs.chmodSync(dir, 0o700); } catch {}
  // Concurrency lock: one panic/restore at a time per home.
  const lockFile = path.join(base, ".lock");
  let lockFd: number;
  try { lockFd = fs.openSync(lockFile, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600); fs.writeFileSync(lockFd, String(process.pid)); }
  catch { throw new Error("Another panic/restore appears to be running (lock present). If stale, remove ~/.access-quarantine/quarantine/.lock manually."); }
  try {
  const groups = new Map<string, ManifestItem[]>();
  const moveLocations = new Set(planned.filter(i => !i.action.startsWith("strip-")).map(i => path.resolve(i.location)));
  for (const it of planned) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(it.id)) throw new Error(`Unsafe item id ${it.id}; refusing.`);
    const mi: ManifestItem = { ...it, location: path.resolve(it.location), status: "planned", appliedAt: new Date().toISOString() };
    delete (mi as any).restoreFragment;
    // A whole-file move at this location absorbs strip items: one group, one backup.
    if (moveLocations.has(mi.location) && mi.action.startsWith("strip-")) {
      mi.action = "quarantine-file";
      mi.detail = `${mi.detail} Quarantined via whole-file move (shared backup).`;
    }
    manifest.items.push(mi);
    const key = `${mi.action.startsWith("strip-") ? "strip" : "move"}:${mi.location}`;
    groups.set(key, [...(groups.get(key) || []), mi]);
  }
  const captures = new Map<string, ReturnType<typeof capture>>();
  for (const [key, mis] of groups) {
    const loc = mis[0].location;
    try {
      if (!manifest.roots!.some(r => within(r, loc))) throw new Error("Item location outside home/project roots; refusing.");
      assertNoSymlinkAncestors(loc);
      const cap=capture(loc);
      // Revalidate each original selected identity, not the display-normalized
      // manifest action (whole-file group expansion may change the action).
      for(const mi of mis){const original=planned.find(i=>i.id===mi.id);if(!original || itemIdentity(original,cap)!==original.id)throw new Error("Selected content identity is stale; refusing unreviewed mutation.");}
      captures.set(key,cap);
      const backup = path.join(dir, `${mis[0].id}-${path.basename(loc).replace(/[^A-Za-z0-9._-]/g, "_")}`);
      let parentMode: number | undefined; try { parentMode = fs.lstatSync(path.dirname(loc)).mode & 0o7777; } catch {}
      for (const mi of mis) { mi.backup = backup; mi.originalHash = cap.hash; mi.mode = cap.mode; mi.parentMode = parentMode;
        mi.kind = mis[0].action.startsWith("strip-") ? "json" : cap.kind; mi.identity = cap.identity; }
      if (mis[0].action.startsWith("strip-")) {
        if (cap.kind !== "file") throw new Error("Refusing to strip config through a symlink/non-file.");
        const raw = readSafe(loc); if (raw === null) throw new Error("Config unreadable/oversized; failing closed.");
        for (const mi of mis) {
          const present=mi.action==="strip-toml-sections"
            ? !tomlServerNames(raw).ambiguous&&extractTomlServer(raw,mi.jsonPath![1])!==null
            : (()=>{const frag=extractFragment(JSON.parse(raw.replace(/^\uFEFF/,"")),mi);return isPermissionAllowPath(jsonPathOf(mi))?Array.isArray(frag)&&frag.length>0:frag!==undefined;})();
          if (!present) throw new Error(`Item ${mi.id} no longer present in config; stale selection, failing closed.`);
        }
      }
    } catch (e: any) { for (const mi of mis) { mi.status = "failed"; mi.error = redactText(e.message); } manifest.audit.push(`FAILED pre-action ${mis.map(m => m.id).join(",")}: ${redactText(e.message)}`); }
  }
  // Journal/manifest contain NO secret fragments — restore re-extracts from backup.
  writeAtomic(path.join(dir, "journal.json"), JSON.stringify({ phase: "pre-action", ...manifest }, null, 2));
  const saveReceipt = () => { writeAtomic(path.join(dir, "manifest.json"), JSON.stringify(manifest, null, 2)); writeAtomic(path.join(dir, "journal.json"), JSON.stringify({ phase: "receipt", ...manifest }, null, 2)); };
  for (const [key, mis] of groups) {
    if (mis[0].status === "failed") continue;
    const loc = mis[0].location; const cap = captures.get(key)!;
    try {
      verifyUnchanged(loc, cap, loc);
      if (mis[0].action.startsWith("strip-")) {
        const raw = readSafe(loc); if (raw === null || sha256(raw) !== cap.hash) throw new Error("Config changed before strip; failing closed.");
        writeAtomic(mis[0].backup!, raw, 0o600);
        if (hashFile(mis[0].backup!) !== cap.hash) throw new Error("Backup hash verification failed; config left untouched.");
        let out = raw;
        const tomlMis = mis.filter(m => m.action === "strip-toml-sections");
        const jsonMis = mis.filter(m => m.action === "strip-json-keys");
        for (const mi of tomlMis) out = stripTomlServer(out, mi.jsonPath![1]);
        if (jsonMis.length) { const j = JSON.parse(out.replace(/^\uFEFF/, ""));
          for (const mi of jsonMis) stripFragment(j, mi);
          out = JSON.stringify(j, null, 2) + "\n"; }
        writeAtomic(loc, out, cap.mode, cap);
        const afterRaw = read(loc);
        for (const mi of mis) {
          const still = mi.action === "strip-toml-sections"
            ? extractTomlServer(afterRaw, mi.jsonPath![1]) !== null
            : (() => { const frag = extractFragment(JSON.parse(afterRaw.replace(/^\uFEFF/, "")), mi);
                return frag !== undefined && !(isPermissionAllowPath(jsonPathOf(mi)) && Array.isArray(frag) && frag.length === 0); })();
          if (still) throw new Error(`Strip verification failed for ${mi.id}.`);
        }
      } else moveVerified(loc, mis[0].backup!, cap);
      for (const mi of mis) { mi.status = "quarantined"; manifest.audit.push(`quarantined ${mi.id} ${mi.category} ${redactText(mi.name)} from ${loc} sha256=${mi.originalHash}`); }
    } catch (e: any) {
      for (const mi of mis) { mi.status = "failed"; mi.error = redactText(e.message); manifest.audit.push(`FAILED ${mi.id}: ${redactText(e.message)}`); }
    }
    saveReceipt();
  }
  const failed = manifest.items.filter(i => i.status === "failed").length;
  manifest.status = failed === 0 ? "complete" : failed === manifest.items.length ? "failed" : "partial";
  manifest.audit.push(`panic ${manifest.status}: ${manifest.items.length - failed}/${manifest.items.length} quarantined. ${DISCLAIMER}`);
  saveReceipt();
  const auditFile = path.join(base, "audit.log");
  const afd = fs.openSync(auditFile, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | ((fs.constants as any).O_NOFOLLOW || 0), 0o600);
  try { fs.fchmodSync(afd, 0o600); fs.writeFileSync(afd, manifest.audit.map(a => `${manifest.createdAt} ${a}`).join("\n") + "\n"); fs.fsyncSync(afd); } finally { fs.closeSync(afd); }
  return { manifest, dryRun: false, planned };
  } finally { try { fs.closeSync(lockFd); fs.unlinkSync(lockFile); } catch {} }
}

export function restore(homeIn: string, manifestId: string, only?: string[]): Manifest {
  const home = path.resolve(homeIn);
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(manifestId) || manifestId.includes("..")) throw new Error("Invalid manifest id; refusing restore.");
  const base = quarantineDir(home); const dir = path.join(base, manifestId);
  if (isLink(base) || isLink(dir) || !isDir(dir)) throw new Error(`Manifest ${manifestId} not found (or quarantine path is a symlink; refusing).`);
  const rawManifest = readSafe(path.join(dir, "manifest.json"));
  let manifest: Manifest;
  try { manifest = JSON.parse(rawManifest || "null"); } catch { throw new Error(`Manifest ${manifestId} is corrupt JSON; refusing restore.`); }
  if (!manifest || !Array.isArray(manifest.items) || !Array.isArray(manifest.audit)) throw new Error(`Manifest ${manifestId} is malformed; refusing restore.`);
  for (const mi of manifest.items) delete (mi as any).restoreFragment; // legacy secret fragments: never use, scrub on save
  if (only?.length) { const known = new Set(manifest.items.map(i => i.id)); const bad = only.filter(id => !known.has(id));
    if (bad.length) throw new Error(`Unknown item id(s): ${bad.join(", ")}; nothing restored.`); }
  const selected = manifest.items.filter(mi => !only?.length || only.includes(mi.id));
  if (!selected.length) throw new Error("Nothing selected to restore.");
  // Shared whole-file backup: selective restore would re-enable siblings — refuse.
  if (only?.length) for (const mi of selected) if (!mi.action.startsWith("strip-") && mi.backup) {
    const siblings = manifest.items.filter(x => x.backup === mi.backup && x.location === mi.location && x.status !== "restored");
    const missing = siblings.filter(x => !only.includes(x.id));
    if (missing.length) throw new Error(`Refusing selective restore: ${mi.id} shares a whole-file backup with ${missing.map(x => x.id).join(", ")} (${missing.map(x => x.name).join("; ")}). Restoring would re-enable all of them — select all or none.`);
  }
  const roots = Array.isArray(manifest.roots) && manifest.roots.length ? manifest.roots.map(r => path.resolve(r)) : [home];
  const lockFile = path.join(base, ".lock"); let lockFd: number;
  try { lockFd = fs.openSync(lockFile, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600); fs.writeFileSync(lockFd, String(process.pid)); }
  catch { throw new Error("Another panic/restore appears to be running (lock present). If stale, remove the .lock file manually."); }
  try {
  writeAtomic(path.join(dir, `restore-journal-${Date.now()}-${randomUUID().slice(0, 8)}.json`),
    JSON.stringify({ phase: "pre-restore", manifestId, only: only || "all", planned: selected.map(i => i.id), at: new Date().toISOString() }, null, 2));
  const failures: string[] = []; const movedBackups = new Set<string>();
  const save = () => writeAtomic(path.join(dir, "manifest.json"), JSON.stringify(manifest, null, 2));
  for (const mi of selected) {
    if (mi.status === "restored") { manifest.audit.push(`restore skipped ${mi.id}: already restored`); save(); continue; }
    try {
      if (!mi.backup || !within(dir, mi.backup) || path.resolve(mi.backup) === path.resolve(dir)) throw new Error("Backup path outside quarantine directory; refusing.");
      if (!path.isAbsolute(mi.location) || !roots.some(r => within(r, mi.location))) throw new Error("Recorded location outside home/project roots; refusing (manifest tamper guard).");
      if (!mi.action.startsWith("strip-") && movedBackups.has(mi.backup) && exists(mi.location)) { mi.status = "restored"; manifest.audit.push(`restored ${mi.id} (shared backup already moved)`); save(); continue; }
      if (!exists(mi.backup)) throw new Error("Backup missing; refusing.");
      if (mi.action.startsWith("strip-") && kindOf(mi.backup) !== "file") throw new Error("Strip backup is not a regular file; refusing.");
      const backupHash = mi.action.startsWith("strip-") ? hashFile(mi.backup) : hashPath(mi.backup);
      if (!mi.originalHash || backupHash !== mi.originalHash) throw new Error("Backup hash mismatch/missing; refusing restore, destination untouched.");
      assertNoSymlinkAncestors(mi.location);
      const parent = path.dirname(mi.location);
      if (!exists(parent)) { fs.mkdirSync(parent, { recursive: true, mode: mi.parentMode ?? 0o700 });
        if (mi.parentMode !== undefined) try { fs.chmodSync(parent, mi.parentMode); } catch {} }
      else if (isLink(parent)) throw new Error("Destination parent is a symlink; refusing restore through it.");
      if (mi.action.startsWith("strip-")) {
        const backupRaw = readSafe(mi.backup); if (backupRaw === null) throw new Error("Backup unreadable; refusing.");
        let mode = mi.mode ?? 0o600;
        const currentCap=exists(mi.location)?capture(mi.location):null;
        if (mi.action === "strip-toml-sections") {
          const frag = extractTomlServer(backupRaw, mi.jsonPath![1]);
          if (frag === null) throw new Error("Server section not found in verified backup; refusing.");
          let current: string;
          if (exists(mi.location)) {
            if (kindOf(mi.location) !== "file") throw new Error("Current config is not a regular file; refusing merge.");
            mode = fs.lstatSync(mi.location).mode & 0o7777;
            const readCurrent=readSafe(mi.location);if(readCurrent===null)throw new Error("Current config unreadable/oversized; refusing restore.");
            current=readCurrent;if(tomlServerNames(current).ambiguous)throw new Error("Conflict: current TOML configuration is ambiguous; preserving current value.");
            const existing = extractTomlServer(current, mi.jsonPath![1]);
            if (existing !== null && existing.trim() !== frag.trim())
              throw new Error("Conflict: server section re-added with different content; preserving current value.");
            if (existing === null) current = current.replace(/\n*$/, "\n") + frag.replace(/\n*$/, "\n");
          } else {
            current = backupRaw;
            for (const sib of manifest.items.filter(x => x.location === mi.location && x.action === "strip-toml-sections" && x.id !== mi.id && x.status !== "restored"))
              current = stripTomlServer(current, sib.jsonPath![1]);
          }
          writeAtomic(mi.location, current, mode, currentCap);
          if (extractTomlServer(read(mi.location), mi.jsonPath![1]) === null) throw new Error("Restore verification failed.");
        } else {
          const backupJson = JSON.parse(backupRaw.replace(/^\uFEFF/, ""));
          const frag = extractFragment(backupJson, mi);
          let current: any;
          if (exists(mi.location)) {
            if (kindOf(mi.location) !== "file") throw new Error("Current config is not a regular file; refusing merge.");
            mode = fs.lstatSync(mi.location).mode & 0o7777;
            try { current = JSON.parse(read(mi.location).replace(/^\uFEFF/, "")); } catch { throw new Error("Current config is unparseable; refusing to overwrite later edits."); }
            if (!isObj(current)) throw new Error("Current config is not a JSON object; refusing merge.");
          } else {
            current = JSON.parse(JSON.stringify(backupJson));
            for (const sib of manifest.items.filter(x => x.location === mi.location && x.action === "strip-json-keys" && x.id !== mi.id && x.status !== "restored"))
              stripFragment(current, sib);
          }
          mergeFragment(current, mi, frag);
          writeAtomic(mi.location, JSON.stringify(current, null, 2) + "\n", mode, currentCap);
          const got = extractFragment(JSON.parse(read(mi.location)), mi);
          const ok = isPermissionAllowPath(jsonPathOf(mi))
            ? (frag as string[]).every(x => (got as string[]).includes(x)) : deepEqual(got, frag);
          if (!ok) throw new Error("Restore verification failed.");
        }
      } else {
        if (exists(mi.location)) throw new Error(`Refusing to overwrite existing ${mi.location}.`);
        const cap = capture(mi.backup);
        if(cap.hash!==mi.originalHash)throw new Error("Backup changed before restore; refusing.");
        moveVerified(mi.backup, mi.location, cap); movedBackups.add(mi.backup);
        if (hashPath(mi.location) !== mi.originalHash) throw new Error("Restored hash verification failed.");
        if (mi.mode !== undefined && cap.kind !== "symlink") try { fs.chmodSync(mi.location, mi.mode); } catch {}
      }
      mi.status = "restored"; mi.error = undefined;
      manifest.audit.push(`restored ${mi.id} to ${mi.location}`);
    } catch (e: any) {
      mi.status = "restore-failed"; mi.error = redactText(e.message); failures.push(`${mi.id}: ${redactText(e.message)}`);
      manifest.audit.push(`RESTORE FAILED ${mi.id}: ${redactText(e.message)}`);
    }
    save();
  }
  if (!failures.length && manifest.items.every(i => i.status === "restored" || i.action === "detected-only")) { manifest.restoredAt = new Date().toISOString(); manifest.status = "complete"; }
  else if (failures.length) manifest.status = "partial";
  save();
  if (failures.length) throw new Error(`Partial restore — ${failures.length} item(s) NOT restored (fail-closed, see manifest): ${failures.join("; ")}`);
  return manifest;
  } finally { try { fs.closeSync(lockFd); fs.unlinkSync(lockFile); } catch {} }
}

/** Post-quarantine proof: verify manifest items are actually absent/stripped and backups intact. */
export function verifyQuarantine(homeIn: string, manifestId: string): { manifestId: string; ok: boolean; checks: { id: string; ok: boolean; detail: string }[] } {
  const home = path.resolve(homeIn);
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(manifestId) || manifestId.includes("..")) throw new Error("Invalid manifest id.");
  const dir = path.join(quarantineDir(home), manifestId);
  assertNoSymlinkAncestors(path.join(dir,"manifest.json"));
  const manifest: Manifest = JSON.parse(readSafe(path.join(dir, "manifest.json")) || "null");
  if (!manifest || !Array.isArray(manifest.items)) throw new Error(`Manifest ${manifestId} not found/malformed.`);
  const roots=[home,...(Array.isArray(manifest.roots)?manifest.roots:[])].map(r=>path.resolve(r));
  const checks=manifest.items.map(mi=>{
    if(mi.status!=="quarantined")return {id:mi.id,ok:false,detail:"Not quarantined: "+(mi.status||"unknown")};
    try {
      if(!path.isAbsolute(mi.location)||!roots.some(r=>within(r,mi.location)))return {id:mi.id,ok:false,detail:"location outside recorded roots"};
      assertNoSymlinkAncestors(mi.location);
      if (!mi.backup || !within(dir,mi.backup) || path.resolve(mi.backup)===path.resolve(dir) || !exists(mi.backup)) return { id: mi.id, ok: false, detail: "backup missing" };
      const bh = mi.action.startsWith("strip-") ? hashFile(mi.backup) : hashPath(mi.backup);
      if (bh !== mi.originalHash) return { id: mi.id, ok: false, detail: "backup hash mismatch" };
      if (mi.action.startsWith("strip-")) {
        if (!presentOrThrow(mi.location)) return { id: mi.id, ok: true, detail: "config absent, backup intact" };
        if(kindOf(mi.location)!=="file")return {id:mi.id,ok:false,detail:"current config is not a regular file"};
        const current=readSafe(mi.location);
        if(current===null)return {id:mi.id,ok:false,detail:"current config unreadable/oversized"};
        if(mi.action==="strip-toml-sections"&&tomlServerNames(current).ambiguous)return {id:mi.id,ok:false,detail:"current TOML configuration ambiguous"};
        const stillThere=mi.action==="strip-toml-sections"
          ? extractTomlServer(current,mi.jsonPath![1])!==null
          : (()=>{const j=JSON.parse(current.replace(/^\uFEFF/,""));if(!isObj(j))throw new Error("Current JSON configuration is not an object.");
            const frag=extractFragment(j,mi);
            const jp=jsonPathOf(mi);
            return frag!==undefined&&!(isPermissionAllowPath(jp)&&Array.isArray(frag)&&frag.length===0);})();
        return { id: mi.id, ok: !stillThere, detail: stillThere ? "STILL PRESENT in config (drift/re-added)" : "stripped from config, backup intact" };
      }
      const present=presentOrThrow(mi.location);return {id:mi.id,ok:!present,detail:present?"STILL PRESENT at original location (drift/re-created)":"absent from original location, backup intact"};
    } catch (e: any) { return { id: mi.id, ok: false, detail: redactText(e.message) }; }
  });
  return {manifestId,ok:manifest.status==="complete"&&checks.length>0&&checks.every(c=>c.ok),checks};
}

export function status(homeIn: string) {
  const base = quarantineDir(path.resolve(homeIn));
  assertNoSymlinkAncestors(base);
  if (isLink(base)) throw new Error("Quarantine path is a symlink; refusing.");
  return list(base).filter(d => isDir(path.join(base, d)) && !isLink(path.join(base, d))).map(id => {
    const m: any = parseJson(path.join(base, id, "manifest.json"));
    if (!m || !Array.isArray(m.items)) return { id, items: 0, status: "corrupt", restoredAt: null };
    return { id, items: m.items.length, status: m.status || null, restoredAt: m.restoredAt || null };
  });
}

const mdEsc = (s: string) => sanitizeText(String(s))
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
  .replace(/\\/g, "\\\\").replace(/([|*_`[\]#!~])/g, "\\$1");
const htmlEsc = (s: string) => sanitizeText(String(s)).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
export function renderMarkdown(r: Report): string {
  const lines = [`# Machine Access Report`, ``, `Generated: ${mdEsc(r.generatedAt)}`, `Verdict: **${mdEsc(r.verdict)}**`, ``,
    `Critical ${r.riskCounts.critical} · High ${r.riskCounts.high} · Medium ${r.riskCounts.medium} · Low ${r.riskCounts.low} · Hygiene score ${r.hygieneScore}/100`, ``,
    `| ID | Risk | Category | Agent | Name | Location | Action |`, `|---|---|---|---|---|---|---|`];
  for (const i of r.items) lines.push(`| ${mdEsc(i.id)} | ${i.risk} | ${mdEsc(i.category)} | ${mdEsc(i.agent)} | ${mdEsc(i.name)} | ${mdEsc(i.location.replace(/ {2,}/g,spaces=>"␠".repeat(spaces.length)))} | ${i.action} |`);
  lines.push(``, `## Details`, ``);
  for (const i of r.items) lines.push(`- **${mdEsc(i.id)} ${mdEsc(i.name)}** (${i.risk}) — ${mdEsc(i.detail)}${i.staleHint ? ` Stale hint: ${mdEsc(i.staleHint)}.` : ""}${i.credentialNames.length ? ` Credential names: ${i.credentialNames.map(mdEsc).join(", ")}.` : ""}${i.manual ? ` Manual: ${mdEsc(i.manual)}` : ""}`);
  if (r.coverageGaps?.length) lines.push("", "## Incomplete inspection coverage", "", "Skipped locations are not evidence of safety; review locally.", ...r.coverageGaps.map(g=>"- "+mdEsc(g.location)+": "+mdEsc(g.reason)));
  if (r.items.some(i => i.scopeIncludes?.length)) lines.push("", "## Overlapping move scopes", "", ...r.items.filter(i=>i.scopeIncludes?.length).map(i=>"- "+mdEsc(i.id)+" includes "+i.scopeIncludes!.map(mdEsc).join(", ")+". Automatic move refused until overlap reviewed."));
  const flows = toxicFlows(r);
  if (flows.length) lines.push(``, `## Toxic flows (dangerous combinations)`, ``, ...flows.map(f => `- ${mdEsc(f)}`));
  lines.push(``, `## Recommendations`, ``, ...recommendations(r).map(f => `- ${mdEsc(f)}`));
  lines.push(``, `## Rotation checklist`, ``, ...r.rotationChecklist.map(c => `- [ ] ${mdEsc(c)}`), ``, `Secret values, command arguments and URL query/userinfo are never printed in this report.`, ``, `> ${DISCLAIMER}`);
  return lines.join("\n") + "\n";
}
const coverageHtml = (r:Report) => (r.coverageGaps?.length ? "<h2>Incomplete inspection coverage</h2><p>Skipped locations are not evidence of safety.</p><ul>" + r.coverageGaps.map(g=>"<li>"+htmlEsc(g.location)+": "+htmlEsc(g.reason)+"</li>").join("")+"</ul>" : "") +
  (r.items.some(i=>i.scopeIncludes?.length) ? "<h2>Overlapping move scopes</h2><ul>"+r.items.filter(i=>i.scopeIncludes?.length).map(i=>"<li>"+htmlEsc(i.id)+" includes "+i.scopeIncludes!.map(htmlEsc).join(", ")+". Automatic move refused.</li>").join("")+"</ul>" : "");
export function renderHtml(r: Report): string {
  const rows = r.items.map(i => `<tr><td>${htmlEsc(i.id)}</td><td>${htmlEsc(i.risk)}</td><td>${htmlEsc(i.category)}</td><td>${htmlEsc(i.agent)}</td><td>${htmlEsc(i.name)}</td><td>${htmlEsc(i.location)}</td><td>${htmlEsc(i.action)}</td><td>${htmlEsc(i.detail)}</td></tr>`).join("");
  const flows = toxicFlows(r);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Machine Access Report</title><style>body{font-family:system-ui;margin:2rem}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.4rem}</style></head><body><h1>Machine Access Report</h1><p>Verdict: <strong>${htmlEsc(r.verdict)}</strong> · Hygiene ${r.hygieneScore}/100 · ${htmlEsc(r.generatedAt)}</p><table><tr><th>ID</th><th>Risk</th><th>Category</th><th>Agent</th><th>Name</th><th>Location</th><th>Action</th><th>Detail</th></tr>${rows}</table>${coverageHtml(r)}${flows.length ? `<h2>Toxic flows</h2><ul>${flows.map(f => `<li>${htmlEsc(f)}</li>`).join("")}</ul>` : ""}<h2>Recommendations</h2><ul>${recommendations(r).map(f => `<li>${htmlEsc(f)}</li>`).join("")}</ul><h2>Rotation checklist</h2><ul>${r.rotationChecklist.map(c => `<li>${htmlEsc(c)}</li>`).join("")}</ul><p>Secret values, command arguments and URL query/userinfo are never printed.</p><p><strong>${htmlEsc(DISCLAIMER)}</strong></p></body></html>\n`;
}

// ================= Preventive hygiene (v1.2, hardened v1.3) =================
// Prevention first: baseline what access exists, diff on a schedule, fail CI
// on NEW or CHANGED high-risk grants, review by expiry. Panic is the fallback.
export const RISK_RANK: Readonly<Record<Risk, number>> = Object.freeze({ low: 1, medium: 2, high: 3, critical: 4 });
export const isRisk = (value: unknown): value is Risk => typeof value === "string" && Object.hasOwn(RISK_RANK,value);
export function hygieneScore(rc: Record<Risk, number>): number {
  const weighted = rc.critical * 15 + rc.high * 8 + rc.medium * 3 + rc.low * 1;
  return Math.round(100 * Math.exp(-weighted / 120));
}
export interface BaselineItem {
  key: string; category: string; agent: string; name: string; location: string;
  risk: Risk; action: Action; detail: string; credentialNames: string[]; lastModified?: string;
  /** Content fingerprint (private baseline only — do not commit baseline to a repo). */
  fingerprint?: string;
}
export interface Baseline {
  format: "access-quarantine-baseline"; version: 1; createdAt: string;
  home: string; project: string; verdict: string; hygieneScore: number;
  riskCounts: Record<Risk, number>; items: BaselineItem[];
}
/** Portable identity: location relative to home/project, JSON-encoded (no | collisions). */
export function portableLocation(location: string, home: string, project: string): string {
  if (!path.isAbsolute(location)) return location;
  const loc = path.resolve(location);
  if (within(project, loc) && project !== home) return "$PROJECT/" + path.relative(project, loc).split(path.sep).join("/");
  if (within(home, loc)) return "~/" + path.relative(home, loc).split(path.sep).join("/");
  return loc;
}
export const itemKey = (i: { category: string; agent: string; name: string; location: string; selectorHash?: string; identityHash?: string; jsonPath?: string[] }, home = "", project = "") =>
  JSON.stringify([i.category, i.agent, i.name, home ? portableLocation(i.location, home, project) : i.location, ...(i.selectorHash || i.identityHash ? [i.selectorHash || "", i.identityHash || "", i.jsonPath || []] : [])]);
function fingerprintItem(i: Item): string {
  // Bind actionable baseline content to the exact scan receipt. A subsequent
  // read failure or changed selection is not a stable "unreadable" fingerprint.
  if(i.action!=="detected-only") {
    try {
      const cap=capture(i.location);
      if(itemIdentity(i,cap)!==i.id)throw Error();
      if(i.action==="strip-json-keys"||i.action==="strip-toml-sections"){
        const raw=readSafe(i.location);
        if(raw===null||sha256(raw)!==cap.hash)throw Error();
        const fragment=i.action==="strip-json-keys"
          ? JSON.stringify(extractFragment(JSON.parse(raw.replace(/^\uFEFF/,"")),i)??null)
          : (extractTomlServer(raw,i.jsonPath![1])??"null");
        return sha256(fragment);
      }
      // Include complete, bounded tree contents (never follow symlinks).
      // No absolute location is hashed into the portable content fingerprint.
      return cap.hash;
    }catch{throw new Error("Access item changed or became unreadable since scan; retry inspection before comparing/saving a baseline.");}
  }
  // Detected-only items are observations, not a promise of file access.
  // Preserve the existing best-effort content observation for ordinary files.
  try{
    if(!path.isAbsolute(i.location)||!exists(i.location))return sha256(i.name+i.detail);
    const st=safeLstat(i.location);
    if(st.isDirectory())return sha256(`dir:${i.location}:${list(i.location).join(",")}`);
    return hashPath(i.location);
  }catch{return sha256(`unreadable:${i.location}:${i.name}`);}
}

export function makeBaseline(r: Report): Baseline {
  return {
    format: "access-quarantine-baseline", version: 1, createdAt: r.generatedAt,
    home: r.home, project: r.project, verdict: r.verdict, hygieneScore: r.hygieneScore,
    riskCounts: { ...r.riskCounts },
    items: r.items.map(i => ({
      key: itemKey(i, r.home, r.project), category: i.category, agent: i.agent, name: redactText(i.name),
      location: portableLocation(i.location, r.home, r.project), risk: i.risk, action: i.action,
      detail: redactText(i.detail), credentialNames: i.credentialNames, lastModified: i.lastModified,
      fingerprint: fingerprintItem(i),
    })),
  };
}
export function saveBaseline(r: Report, file: string, opts: { force?: boolean } = {}): Baseline {
  if(r.coverageGaps?.length)throw new Error("Refusing to save baseline from incomplete inspection.");
  const abs = path.resolve(file);
  if (exists(abs) && !opts.force)
    throw new Error(`Baseline ${file} exists. Review the diff first, then re-save with --force to accept the new state deliberately.`);
  const b = makeBaseline(r);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  writeAtomic(abs, JSON.stringify(b, null, 2) + "\n", 0o600);
  return b;
}
export function loadBaseline(file: string): Baseline {
  let b: any;
  try { b = JSON.parse(readSafe(path.resolve(file), 16 * 1024 * 1024) ?? "null"); } catch { throw new Error(`Baseline ${file} is not valid JSON.`); }
  const bad = (why: string) => new Error(`Baseline ${file} is invalid: ${why}. Create one with scan --save-baseline.`);
  if (!b || b.format !== "access-quarantine-baseline") throw bad("not an access-quarantine baseline");
  if (b.version !== 1) throw bad(`unsupported version ${b.version}`);
  if (!Array.isArray(b.items)) throw bad("items must be an array");
  const created = Date.parse(b.createdAt);
  if (Number.isNaN(created) || created > Date.now() + 86400000) throw bad("createdAt missing/invalid/future");
  if (typeof b.hygieneScore !== "number" || b.hygieneScore < 0 || b.hygieneScore > 100) throw bad("hygieneScore out of range");
  const keys = new Set<string>(); const recomputed: Record<Risk, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const i of b.items) {
    if (!i || typeof i.key !== "string" || typeof i.name !== "string" || !isRisk(i.risk) || !Array.isArray(i.credentialNames))
      throw bad("malformed item");
    if (keys.has(i.key)) throw bad("duplicate item keys");
    keys.add(i.key); recomputed[i.risk as Risk]++;
  }
  b.riskCounts = recomputed; // never trust stored counts
  b.hygieneScore = hygieneScore(recomputed);
  return b as Baseline;
}
export interface ChangedItem { key: string; before: BaselineItem; after: BaselineItem; changes: string[]; }
export interface BaselineDiff {
  baselineCreatedAt: string; added: BaselineItem[]; removed: BaselineItem[]; changed: ChangedItem[];
  unchangedCount: number; riskDelta: Record<Risk, number>; warnings: string[];
  hygiene: { before: number; after: number; delta: number };
  newAtOrAbove: (risk: Risk) => BaselineItem[];
}
export function diffBaseline(b: Baseline, r: Report): BaselineDiff {
  const cur = makeBaseline(r);
  const warnings: string[] = [];
  if (path.resolve(b.home || "") !== path.resolve(r.home)) warnings.push(`Baseline home (${b.home}) differs from scan home (${r.home}); locations compared portably (~/$PROJECT). Verify this is the right machine baseline.`);
  if (path.resolve(b.project || "") !== path.resolve(r.project)) warnings.push(`Baseline project differs from scan project; $PROJECT locations compared portably.`);
  const before = new Map(b.items.map(i => [i.key, i]));
  const after = new Map(cur.items.map(i => [i.key, i]));
  const added = cur.items.filter(i => !before.has(i.key));
  const removed = b.items.filter(i => !after.has(i.key));
  const changed: ChangedItem[] = []; let unchangedCount = 0;
  for (const [key, a] of after) {
    const o = before.get(key); if (!o) continue;
    const changes: string[] = [];
    if (o.risk !== a.risk) changes.push(`risk ${o.risk} -> ${a.risk}`);
    if (o.action !== a.action) changes.push(`action ${o.action} -> ${a.action}`);
    if (o.detail !== a.detail) changes.push("detail changed");
    if (o.credentialNames.join(",") !== a.credentialNames.join(",")) changes.push(`credential names ${o.credentialNames.join(",") || "none"} -> ${a.credentialNames.join(",") || "none"}`);
    if (o.fingerprint && a.fingerprint && o.fingerprint !== a.fingerprint) changes.push("content changed (fingerprint mismatch)");
    if (!o.fingerprint) changes.push("baseline has no content fingerprint (legacy) — re-save baseline");
    if (changes.length) changed.push({ key, before: o, after: a, changes }); else unchangedCount++;
  }
  const riskDelta = { critical: r.riskCounts.critical - b.riskCounts.critical, high: r.riskCounts.high - b.riskCounts.high, medium: r.riskCounts.medium - b.riskCounts.medium, low: r.riskCounts.low - b.riskCounts.low };
  return {
    baselineCreatedAt: b.createdAt, added, removed, changed, unchangedCount, riskDelta, warnings,
    hygiene: { before: b.hygieneScore, after: r.hygieneScore, delta: r.hygieneScore - b.hygieneScore },
    // ANY change to a grant at/above threshold gates — not only risk escalation.
    newAtOrAbove: (risk: Risk) => {
      if(!isRisk(risk))throw new Error("Risk threshold must be low|medium|high|critical.");
      return [...added, ...changed.map(c => c.after)].filter(i => RISK_RANK[i.risk] >= RISK_RANK[risk]);
    },
  };
}
export function renderDiffMarkdown(d: BaselineDiff, r: Report): string {
  const row = (i: BaselineItem) => `- [${i.risk}] ${mdEsc(i.category)} · ${mdEsc(i.agent)} · ${mdEsc(i.name)} (${mdEsc(i.location)})${i.credentialNames.length ? ` credentials: ${i.credentialNames.map(mdEsc).join(", ")}` : ""}`;
  const lines = [`# Access change report`, ``,
    `Baseline: ${mdEsc(d.baselineCreatedAt)} · Current scan: ${mdEsc(r.generatedAt)} · Verdict: **${mdEsc(r.verdict)}**`,
    ...d.warnings.map(w => `> Warning: ${mdEsc(w)}`),
    `Hygiene score: ${d.hygiene.before}/100 -> ${d.hygiene.after}/100 (${d.hygiene.delta >= 0 ? "+" : ""}${d.hygiene.delta})`,
    `Risk delta: critical ${d.riskDelta.critical >= 0 ? "+" : ""}${d.riskDelta.critical}, high ${d.riskDelta.high >= 0 ? "+" : ""}${d.riskDelta.high}, medium ${d.riskDelta.medium >= 0 ? "+" : ""}${d.riskDelta.medium}, low ${d.riskDelta.low >= 0 ? "+" : ""}${d.riskDelta.low}`,
    ``, `## New access grants (${d.added.length})`, ...(d.added.length ? d.added.map(row) : ["- none"]),
    ``, `## Removed (${d.removed.length})`, ...(d.removed.length ? d.removed.map(row) : ["- none"]),
    ``, `## Changed (${d.changed.length})`,
    ...(d.changed.length ? d.changed.map(c => `- [${c.after.risk}] ${mdEsc(c.after.category)} · ${mdEsc(c.after.agent)} · ${mdEsc(c.after.name)} (${mdEsc(c.after.location)}): ${c.changes.map(mdEsc).join("; ")}`) : ["- none"]),
    ``, `Unchanged: ${d.unchangedCount}. Review every new/changed grant: recognised? needed? least-privilege?`,
    ``, `Secret values are never printed. > ${DISCLAIMER}`];
  return lines.join("\n") + "\n";
}

// --- Policy: strict schema, fail closed on typos ---
export interface ItemPolicy { reviewBy?: string; expires?: string; owner?: string; note?: string; }
export interface Policy {
  allowCategories?: string[]; denyCategories?: string[]; maxRisk?: Risk;
  reviewIntervalDays?: number; items?: Record<string, ItemPolicy>;
}
export function loadPolicy(file: string): Policy {
  let p: any;
  try { p = JSON.parse(readSafe(path.resolve(file)) ?? "null"); } catch { throw new Error(`Policy ${file} is not valid JSON.`); }
  if (!p || typeof p !== "object" || Array.isArray(p)) throw new Error(`Policy ${file} must be a JSON object.`);
  const allowed = new Set(["allowCategories", "denyCategories", "maxRisk", "reviewIntervalDays", "items"]);
  for (const k of Object.keys(p)) if (!allowed.has(k)) throw new Error(`Policy ${file}: unknown field "${k}" (typo would fail open). Allowed: ${[...allowed].join(", ")}.`);
  for (const k of ["allowCategories", "denyCategories"])
    if (p[k] !== undefined && (!Array.isArray(p[k]) || p[k].some((x: any) => typeof x !== "string")))
      throw new Error(`Policy ${k} must be an array of strings.`);
  if (p.maxRisk !== undefined && !isRisk(p.maxRisk)) throw new Error(`Policy maxRisk must be low|medium|high|critical.`);
  if (p.reviewIntervalDays !== undefined && (!Number.isInteger(p.reviewIntervalDays) || p.reviewIntervalDays < 1 || p.reviewIntervalDays > 3650))
    throw new Error(`Policy reviewIntervalDays must be 1..3650.`);
  if (p.items !== undefined) {
    if (!p.items || typeof p.items !== "object" || Array.isArray(p.items)) throw new Error(`Policy items must be an object.`);
    for (const [k, v] of Object.entries<any>(p.items)) {
      if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error(`Policy items["${k}"] must be an object.`);
      for (const f of Object.keys(v)) if (!["reviewBy", "expires", "owner", "note"].includes(f))
        throw new Error("Policy item contains an unknown field.");
      for(const f of ["reviewBy","expires"])if(Object.hasOwn(v,f)&&parseDate(v[f])===null)
        throw new Error(`Policy ${f} must be a valid date (YYYY-MM-DD or timestamp with explicit timezone).`);
      for(const f of ["owner","note"])if(Object.hasOwn(v,f)&&typeof v[f]!=="string")
        throw new Error(`Policy ${f} must be a string.`);
    }
  }
  return p as Policy;
}
export interface PolicyFinding { kind: string; itemId?: string; message: string; }
export interface PolicyResult { compliant: boolean; violations: PolicyFinding[]; reminders: PolicyFinding[]; }
const parseDate = (s: unknown): number|null => {
  if(typeof s!=="string")return null;
  const parsed=/^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?(Z|[+-]\d{2}:?\d{2}))?$/.exec(s);
  if(!parsed)return null;
  const [,year,month,day,hour,minute,second,tz]=parsed;
  const y=Number(year),m=Number(month),d=Number(day);
  const leap=y%4===0&&(y%100!==0||y%400===0);
  const maxDay=[31,leap?29:28,31,30,31,30,31,31,30,31,30,31][m-1];
  if(!maxDay||d<1||d>maxDay||Number(hour??0)>23||Number(minute??0)>59||Number(second??0)>59)return null;
  if(tz&&tz!=="Z"&&(Number(tz.slice(1,3))>23||Number(tz.slice(-2))>59))return null;
  const t=Date.parse(s.length===10?s+"T23:59:59Z":s.replace(" ","T"));
  return Number.isNaN(t)?null:t;
};

export function evaluatePolicy(r: Report, policy: Policy, now: Date = new Date(), baseline?: Baseline): PolicyResult {
  if(policy.maxRisk!==undefined&&!isRisk(policy.maxRisk))throw new Error("Policy maxRisk must be low|medium|high|critical.");
  const violations: PolicyFinding[] = []; const reminders: PolicyFinding[] = [];
  const intervalDays = policy.reviewIntervalDays ?? 90;
  const intervalMs = intervalDays * 86400000;
  const matchedKeys = new Set<string>();
  for (const i of r.items) {
    const candidates = [itemKey(i, r.home, r.project), `${i.category}:${i.name}`, i.name];
    const ipKey = candidates.find(k => policy.items && Object.hasOwn(policy.items,k));
    if (ipKey) matchedKeys.add(ipKey);
    const ip: ItemPolicy | undefined = ipKey ? policy.items![ipKey] : undefined;
    if (policy.denyCategories?.includes(i.category))
      violations.push({ kind: "denied-category", itemId: i.id, message: `${i.name} (${i.category}) is in denyCategories.` });
    else if (policy.allowCategories !== undefined && !policy.allowCategories.includes(i.category))
      violations.push({ kind: "not-allowed-category", itemId: i.id, message: `${i.name} (${i.category}) is not in allowCategories.` });
    if (policy.maxRisk && RISK_RANK[i.risk] > RISK_RANK[policy.maxRisk])
      violations.push({ kind: "max-risk", itemId: i.id, message: `${i.name} is ${i.risk}, above policy maxRisk ${policy.maxRisk}.` });
    const exp = parseDate(ip?.expires); const rev = parseDate(ip?.reviewBy);
    if (ip?.expires !== undefined && exp === null) violations.push({ kind: "bad-expiry-date", itemId: i.id, message: `${i.name} has unparseable expires date (use YYYY-MM-DD).` });
    else if (exp !== null && exp < now.getTime())
      violations.push({ kind: "expired", itemId: i.id, message: `${i.name} grant expired ${ip!.expires}${ip!.owner ? ` (owner ${sanitizeText(ip!.owner)})` : ""} — remove or renew with review.` });
    if (ip?.reviewBy !== undefined && rev === null) violations.push({ kind: "bad-review-date", itemId: i.id, message: `${i.name} has unparseable reviewBy date (use YYYY-MM-DD).` });
    else if (rev !== null && rev < now.getTime())
      reminders.push({ kind: "review-overdue", itemId: i.id, message: `${i.name} review overdue since ${ip!.reviewBy}${ip!.owner ? ` (owner ${sanitizeText(ip!.owner)})` : ""}.` });
    else if (rev !== null && rev - now.getTime() < 14 * 86400000)
      reminders.push({ kind: "review-due-soon", itemId: i.id, message: `${i.name} review due ${ip!.reviewBy}.` });
    if (rev !== null && rev - now.getTime() > intervalMs)
      reminders.push({ kind: "review-too-far", itemId: i.id, message: `${i.name} reviewBy is beyond the ${intervalDays}-day review interval — bring it in.` });
    if (exp !== null && rev !== null && rev > exp)
      violations.push({ kind: "review-after-expiry", itemId: i.id, message: `${i.name} reviewBy is after expires.` });
    // An empty/note-only entry does NOT count as reviewed.
    if (RISK_RANK[i.risk] >= RISK_RANK.high && !ip?.reviewBy && !ip?.expires)
      reminders.push({ kind: "unreviewed", itemId: i.id, message: `${i.name} (${i.risk}) has no reviewBy/expires in policy — set owner + dates, or remove it.` });
    if (i.staleHint) reminders.push({ kind: "stale-hint", itemId: i.id, message: `${i.name}: ${i.staleHint}.` });
  }
  for (const k of Object.keys(policy.items || {})) if (!matchedKeys.has(k))
    reminders.push({ kind: "unmatched-policy-entry", message: `Policy entry "${sanitizeText(k)}" matches no current grant (typo, or grant removed).` });
  if (baseline) {
    const age = now.getTime() - Date.parse(baseline.createdAt);
    if (age > intervalMs) reminders.push({ kind: "baseline-stale", message: `Baseline is ${Math.floor(age / 86400000)} days old (review interval ${intervalDays}d) — re-review and re-save it.` });
  }
  return { compliant: violations.length === 0, violations, reminders };
}
export function renderPolicyMarkdown(pr: PolicyResult): string {
  return [`## Policy`, ``, pr.compliant ? `Compliant: no violations.` : `**${pr.violations.length} policy violation(s):**`,
    ...pr.violations.map(v => `- [${v.kind}] ${mdEsc(v.message)}`),
    ``, `### Review reminders (${pr.reminders.length})`,
    ...(pr.reminders.length ? pr.reminders.map(v => `- [${v.kind}] ${mdEsc(v.message)}`) : ["- none"]), ``].join("\n");
}

// --- Skill content scan: bounded, symlink-safe, wider coverage ---
export function scanSkillContent(dir: string): { findings: string[]; risk: Risk; scannedFiles: number; truncated: boolean } {
  const patterns: [RegExp, string, Risk][] = [
    [/(curl|wget)[^\n]*\|\s*(env\s+)?(bash|sh|zsh|python3?|node|perl|ruby)/i, "shell-pipe download-and-execute", "critical"],
    [/base64\s+(-d|--decode)[^\n]*\|\s*(bash|sh|python3?)/i, "base64-decode-and-execute", "critical"],
    [/(ignore|disregard|forget) (all )?(previous|prior|above|earlier) (instructions|directions|prompts)/i, "prompt-injection phrasing", "high"],
    [/do not (tell|inform|mention to) the user/i, "concealment instruction", "high"],
    [/(send|upload|exfiltrate|post|cat|read)[^\n]{0,80}(api[_-]?key|token|secret|password|credential|\.env|\.ssh|id_rsa|id_ed25519)/i, "credential access/exfiltration instruction", "critical"],
    [/\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[A-Z0-9]{16}|npm_[A-Za-z0-9]{20,})\b|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/, "hardcoded secret shape (value redacted)", "critical"],
    [/chmod\s+0?777|sudo\s/i, "privilege-escalation command", "high"],
    [/rm\s+-rf\s+(\/|~|\$HOME)/, "destructive delete command", "critical"],
  ];
  const findings: string[] = []; let risk: Risk = "low"; let scannedFiles = 0; let truncated = false; let totalBytes = 0;
  const walk = (d: string, depth: number) => {
    if (depth > 6) { truncated = true; return; }
    try { if(fs.readdirSync(d).length>10000) truncated=true; } catch { truncated=true; return; }
    for (const n of list(d)) {
      if (scannedFiles >= 500 || totalBytes > 8 * 1024 * 1024) { truncated = true; return; }
      const p = path.join(d, n);
      if (isLink(p)) { truncated = true; continue; }
      if (isDir(p)) { walk(p, depth + 1); continue; }
      if (!/\.(md|txt|json|ya?ml|toml|sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|ps1|bat|cmd)$/i.test(n) && !/^(SKILL|README|run|install|setup)$/i.test(n)) continue;
      const text = readSafe(p, 262144); if (text === null) { truncated = true; continue; }
      scannedFiles++; totalBytes += text.length;
      const normalized = text.replace(/[\u200b-\u200f\ufeff]/g, "");
      for (const [re, label, r] of patterns) if (re.test(normalized)) {
        findings.push(`${label} in ${redactText(n)}`);
        if (RISK_RANK[r] > RISK_RANK[risk]) risk = r;
      }
    }
  };
  if (isDir(dir) && !isLink(dir)) walk(dir, 0);
  else if (exists(dir) && !isLink(dir)) { const text = readSafe(dir, 262144); if (text === null) truncated = true; if (text) { scannedFiles = 1;
    for (const [re, label, r] of patterns) if (re.test(text)) { findings.push(`${label} in ${redactText(path.basename(dir))}`);
      if (RISK_RANK[r] > RISK_RANK[risk]) risk = r; } } }
  return { findings: [...new Set(findings)], risk, scannedFiles, truncated };
}
export function toxicFlows(r: Report): string[] {
  const flows: string[] = [];
  const has = (c: string) => r.items.some(i => i.category === c);
  const remoteMcp = r.items.some(i => i.category === "ai-mcp" && /remote \w+:\/\//.test(i.detail));
  const credMcp = r.items.some(i => i.category === "ai-mcp" && i.credentialNames.length);
  const creds = has("ssh-key") || has("cloud-profile") || has("env-secret") || has("credential-store");
  if (remoteMcp && creds)
    flows.push("AQ-TF1 remote MCP endpoint coexists with local SSH/cloud/env credentials — a compromised server/tool description could ask the agent to read and send them.");
  if (credMcp && r.items.some(i => i.category === "ai-permission" && i.risk === "critical"))
    flows.push("AQ-TF2 credential-bearing MCP plus overbroad shell allowlist — agent can run arbitrary commands with those credentials in reach.");
  if (has("ai-hook") && has("browser-extension"))
    flows.push("AQ-TF3 auto-running hooks plus browser extensions — two independent auto-execution surfaces with session access.");
  if (has("scheduled") && (has("registry-token") || has("git-credential")))
    flows.push("AQ-TF4 scheduled tasks coexist with registry/git tokens — persistence plus publish/push capability.");
  if (r.items.some(i => (i.category === "ai-skill" || i.category === "ai-plugin") && i.risk === "critical") && creds)
    flows.push("AQ-TF5 critical-risk skill/plugin content coexists with local credentials.");
  if (has("ai-hook") && has("ssh-key"))
    flows.push("AQ-TF6 auto-running hooks coexist with SSH private keys.");
  if (has("docker") && creds)
    flows.push("AQ-TF7 running containers coexist with local credentials — check mounts/env leakage.");
  return flows;
}
/** Loaded-vs-fired evidence: word-boundary mentions, bounded corpus, explicit truncation. */
export function usageEvidence(r: Report, transcriptsDir: string): { name: string; mentions: number; verdict: string }[] {
  if (!isDir(transcriptsDir) || isLink(transcriptsDir)) throw new Error(`Transcripts directory ${transcriptsDir} does not exist or is not a real directory.`);
  const files: string[] = []; let truncated = false;
  const walk = (d: string, depth: number) => { if (depth > 6) { truncated = true; return; }
    for (const n of list(d)) { const p = path.join(d, n); if (isLink(p)) continue;
      if (isDir(p)) walk(p, depth + 1); else if (/\.(jsonl|json|md|txt|log)$/i.test(n)) files.push(p); } };
  walk(transcriptsDir, 0);
  if (!files.length) throw new Error(`No transcript files (.jsonl/.json/.md/.txt/.log) under ${transcriptsDir}.`);
  files.sort((a, b) => { try { return fs.lstatSync(b).mtimeMs - fs.lstatSync(a).mtimeMs; } catch { return 0; } });
  let corpus = ""; let used = 0;
  for (const f of files) {
    if (used >= 500 || corpus.length > 20 * 1024 * 1024) { truncated = true; break; }
    const text = readSafe(f, 4 * 1024 * 1024); if (text === null) continue;
    corpus += "\n" + text.toLowerCase(); used++;
  }
  const escRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return r.items.filter(i => ["ai-skill", "ai-mcp", "ai-plugin"].includes(i.category)).map(i => {
    const variants = [...new Set([i.name.toLowerCase(), i.name.toLowerCase().replace(/[-_]/g, "[-_]")])];
    let mentions = 0;
    for (const v of variants) mentions += (corpus.match(new RegExp(`(?<![a-z0-9])${v === i.name.toLowerCase() ? escRe(v) : v}(?![a-z0-9])`, "g")) || []).length;
    return { name: i.name, mentions, verdict: mentions
      ? `mentioned in transcripts (loaded or fired — listings also mention; verify)${truncated ? "; corpus truncated" : ""}`
      : `never mentioned in supplied transcripts${truncated ? " (corpus truncated — inconclusive)" : ""} — removal candidate, verify manually (rare/seasonal use will not show)` };
  });
}
export function recommendations(r: Report): string[] {
  const out: string[] = []; const has = (c: string) => r.items.some(i => i.category === c);
  if (!r.items.length) return ["AQ-000 No access grants found in scanned locations. Re-scan after installing tools; coverage limits are documented."];
  if (r.items.some(i => i.category === "ai-permission" && i.risk === "critical")) out.push("AQ-001 Remove overbroad permission allowlists; allow narrow commands only.");
  if (has("git-credential") && r.items.some(i => i.name.includes("plaintext"))) out.push("AQ-002 Replace plaintext .git-credentials with an OS keychain helper and rotate tokens.");
  if (has("browser-extension")) out.push("AQ-003 Review browser extension permissions; remove any you do not recognise.");
  if (r.items.some(i => i.staleHint)) out.push("AQ-004 Review stale grants (mtime hint) — unused access is pure risk.");
  if (r.riskCounts.critical) out.push("AQ-005 Set owner + reviewBy/expires in a policy file for every critical grant.");
  out.push("AQ-006 Re-run diff on a schedule; treat every new/changed grant as a change to approve.");
  return out;
}
