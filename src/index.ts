
import { createHash, randomUUID } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

export type Risk = "critical" | "high" | "medium" | "low";
export type Action = "quarantine-file" | "quarantine-dir" | "strip-json-keys" | "detected-only";
export interface Item {
  id: string; category: string; agent: string; name: string; location: string;
  risk: Risk; score: number; action: Action; detail: string;
  credentialNames: string[]; jsonKeys?: string[]; jsonPath?: string[]; manual?: string;
}
export const DISCLAIMER = "Quarantine moves or strips local configuration only. It does NOT revoke provider-side grants or credentials, and does NOT stop already-running processes or containers. Rotate/revoke credentials at each provider and stop running processes separately.";
export interface ScanOptions { home?: string; project?: string; platform?: string; processes?: string; docker?: string; }
export interface Report {
  generatedAt: string; home: string; project: string; verdict: string;
  counts: Record<string, number>; riskCounts: Record<Risk, number>;
  items: Item[]; rotationChecklist: string[]; inputHashes: Record<string, string>; disclaimer: string;
}
export type ItemStatus = "planned" | "quarantined" | "failed" | "restored" | "restore-failed" | "skipped";
export interface ManifestItem extends Item {
  backup?: string; originalHash?: string; appliedAt?: string; status?: ItemStatus; error?: string;
  mode?: number; kind?: "file" | "dir" | "symlink" | "json"; identity?: { dev: number; ino: number };
  /** Private manifest only (0600): the exact fragment stripped, for per-key selective restore. Never in reports. */
  restoreFragment?: unknown;
}
export interface Manifest { id: string; createdAt: string; home: string; items: ManifestItem[]; audit: string[]; restoredAt?: string; status?: "planned" | "complete" | "partial" | "failed"; disclaimer?: string; }

const SECRET_NAME = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE|SESSION|COOKIE|API[_-]?KEY)/i;
/** Scrub anything secret-bearing from free text before it can reach a report/audit line. */
export function redactText(s: string): string {
  return String(s)
    .replace(/\b([a-z][a-z0-9+.-]*):\/\/([^\s"'<>\/?#@]+@)?([A-Za-z0-9.-]+(?::\d+)?)(?:[^\s"'<>]*)?/gi, (_m, scheme, _ui, host) => `${scheme}://${host}/[redacted]`)
    .replace(/\b(Bearer|Basic)\s+\S+/gi, "$1 [redacted]")
    .replace(/((?:--?[A-Za-z0-9_-]*(?:key|token|secret|password|passwd|credential|auth)[A-Za-z0-9_-]*)(?:=|\s+))\S+/gi, "$1[redacted]")
    .replace(/\b([A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)[A-Z0-9_]*)\s*=\s*\S+/g, "$1=[redacted]")
    .replace(/\b(sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AKIA[A-Z0-9]{12,})\b/g, "[redacted]")
    .replace(/\b[A-Za-z0-9+/=_-]{40,}\b/g, "[redacted]");
}
const safeLabel = (s: string) => { const b = path.basename(String(s).trim().split(/\s+/)[0] || ""); return /^[A-Za-z0-9._-]{1,64}$/.test(b) ? b : "[redacted]"; };
/** Names only: command basename or URL scheme+host. Args, paths, query and userinfo never surface. */
function transportLabel(cfg: any): string {
  if (cfg?.url) { try { const u = new URL(String(cfg.url)); return `remote ${u.protocol}//${u.hostname} (path/query/userinfo redacted)`; } catch { return "remote endpoint (redacted)"; } }
  if (cfg?.command) return `local command ${safeLabel(String(cfg.command))} (arguments redacted)`;
  return "unknown transport";
}
export const sha256 = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");
const exists = (p: string) => { try { fs.lstatSync(p); return true; } catch { return false; } };
const isDir = (p: string) => { try { return fs.lstatSync(p).isDirectory(); } catch { return false; } };
const read = (p: string) => { try { return fs.readFileSync(p, "utf8"); } catch { return ""; } };
const list = (p: string) => { try { return fs.readdirSync(p).sort(); } catch { return [] as string[]; } };
let seq = 0;
function item(category: string, agent: string, name: string, location: string, risk: Risk, action: Action, detail: string, credentialNames: string[] = [], jsonKeys?: string[], manual?: string): Item {
  const score = { critical: 40, high: 25, medium: 12, low: 4 }[risk];
  return { id: `${category}-${++seq}`, category, agent, name: redactText(name), location, risk, score, action, detail: redactText(detail), credentialNames: [...new Set(credentialNames.filter(n => /^[A-Za-z_][A-Za-z0-9_]*$/.test(n)))].sort(), jsonKeys, manual: manual ? redactText(manual) : manual };
}
function parseJson(p: string): any { try { return JSON.parse(read(p)); } catch { return null; } }
function envNamesFromObject(obj: any): string[] {
  const out: string[] = [];
  const walk = (v: any) => {
    if (!v || typeof v !== "object") return;
    for (const [k, val] of Object.entries(v)) {
      if (SECRET_NAME.test(k)) out.push(k);
      if (typeof val === "string" && /\$\{?([A-Z][A-Z0-9_]{2,})/.test(val)) { const m = val.match(/\$\{?([A-Z][A-Z0-9_]{2,})/g) || []; for (const x of m) { const n = x.replace(/[${}]/g, ""); if (SECRET_NAME.test(n)) out.push(n); } }
      walk(val);
    }
  };
  walk(obj); return out;
}
const OVERBROAD = [/^Bash\(\*\)$/, /^Bash\((python3?|node|bash|sh|zsh|powershell|pwsh|ruby|perl|php):\*\)$/, /^\*$/, /dangerously/i, /bypassPermissions/, /approval.*never/i, /sandbox.*danger-full-access/i];
function mcpRisk(cfg: any): Risk {
  const s = JSON.stringify(cfg || {});
  if (/(curl|wget)[^"]*\|\s*(bash|sh)|rm\s+-rf|sudo|chmod\s+777|--privileged|docker\.sock/i.test(s)) return "critical";
  if (SECRET_NAME.test(s) || /https?:\/\//i.test(s)) return "high";
  return "medium";
}
function scanMcpJson(items: Item[], file: string, agent: string, label: string) {
  if (!exists(file)) return;
  const j = parseJson(file); if (!j) { items.push(item("ai-config", agent, `${label} (unparseable)`, file, "medium", "quarantine-file", "Config exists but is not valid JSON; quarantine moves the whole file.")); return; }
  const container = j.mcpServers ? "mcpServers" : j.mcp_servers ? "mcp_servers" : "servers";
  const servers = j[container] || {};
  for (const [name, cfg] of Object.entries<any>(servers)) {
    const it = item("ai-mcp", agent, name, file, mcpRisk(cfg), "strip-json-keys",
      `MCP server via ${transportLabel(cfg)}. Quarantine strips it from config (private backup kept); this does not revoke its grants or stop a running server.`,
      envNamesFromObject(cfg), [`${container}.${name}`]);
    it.jsonPath = [container, name]; items.push(it);
  }
  const perms: string[] = j.permissions?.allow || j.allow || [];
  for (const p of perms) if (OVERBROAD.some(r => r.test(String(p))))
    { const it = item("ai-permission", agent, String(p), file, "critical", "strip-json-keys", "Overbroad permission allowlist entry: equivalent to arbitrary code execution.", [], ["permissions.allow"]); it.jsonPath = ["permissions", "allow"]; items.push(it); }
  if (j.hooks && Object.keys(j.hooks).length)
    { const it = item("ai-hook", agent, Object.keys(j.hooks).join(", "), file, "high", "strip-json-keys", "Hooks run shell commands automatically on agent events.", envNamesFromObject(j.hooks), ["hooks"]); it.jsonPath = ["hooks"]; items.push(it); }
  if (j.permissions?.defaultMode === "bypassPermissions")
    { const it = item("ai-permission", agent, "bypassPermissions", file, "critical", "strip-json-keys", "Permission prompts bypassed entirely.", [], ["permissions.defaultMode"]); it.jsonPath = ["permissions", "defaultMode"]; items.push(it); }
}
function scanDirItems(items: Item[], dir: string, category: string, agent: string, risk: Risk, detail: string) {
  for (const name of list(dir)) { const p = path.join(dir, name); if (isDir(p) || exists(p)) items.push(item(category, agent, name, p, risk, isDir(p) ? "quarantine-dir" : "quarantine-file", detail)); }
}

export function scan(opts: ScanOptions = {}): Report {
  seq = 0;
  const home = opts.home || os.homedir();
  const project = opts.project || process.cwd();
  const platform = opts.platform || process.platform;
  const items: Item[] = []; const hashes: Record<string, string> = {};
  const H = (...p: string[]) => path.join(home, ...p);
  const P = (...p: string[]) => path.join(project, ...p);

  // --- AI agents ---
  scanMcpJson(items, H(".claude.json"), "Claude Code", "~/.claude.json");
  scanMcpJson(items, H(".claude", "settings.json"), "Claude Code", "settings");
  scanMcpJson(items, P(".mcp.json"), "Claude Code / MCP", ".mcp.json");
  scanMcpJson(items, P(".claude", "settings.json"), "Claude Code", "project settings");
  const desktop = platform === "darwin" ? H("Library", "Application Support", "Claude", "claude_desktop_config.json")
    : platform === "win32" ? H("AppData", "Roaming", "Claude", "claude_desktop_config.json")
    : H(".config", "Claude", "claude_desktop_config.json");
  scanMcpJson(items, desktop, "Claude Desktop", "desktop config");
  scanDirItems(items, H(".claude", "skills"), "ai-skill", "Claude Code", "high", "Skill: instructions + possible scripts the agent follows. Quarantine moves the directory.");
  scanDirItems(items, H(".claude", "plugins"), "ai-plugin", "Claude Code", "high", "Plugin installed for the agent. Quarantine moves the directory.");
  scanDirItems(items, P(".claude", "skills"), "ai-skill", "Claude Code (project)", "high", "Project skill. Quarantine moves the directory.");
  // Codex TOML (parse section headers + key names only)
  const codex = H(".codex", "config.toml");
  if (exists(codex)) {
    const text = read(codex); hashes[codex] = sha256(text);
    for (const m of text.matchAll(/\[mcp_servers\.([A-Za-z0-9_-]+)\]/g))
      items.push(item("ai-mcp", "Codex", m[1], codex, "high", "quarantine-file", "Codex MCP server. Quarantine moves the whole config.toml (restore puts it back).", [...text.matchAll(/^([A-Z][A-Z0-9_]{2,})\s*=/gm)].map(x => x[1]).filter(n => SECRET_NAME.test(n))));
    if (/approval_policy\s*=\s*"never"|sandbox_mode\s*=\s*"danger-full-access"/.test(text))
      items.push(item("ai-permission", "Codex", "approval/sandbox weakened", codex, "critical", "quarantine-file", "Codex approval or sandbox restrictions disabled in config."));
  }
  scanDirItems(items, H(".agents", "skills"), "ai-skill", "Codex", "high", "Codex skill. Quarantine moves the directory.");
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
  for (const [file, agent] of [[H(".cursor", "hooks.json"), "Cursor"], [P(".cursor", "hooks.json"), "Cursor"], [H(".codex", "hooks.json"), "Codex"]] as const) {
    if (exists(file)) items.push(item("ai-hook", agent, "hooks.json", file, "high", "quarantine-file", "Hook commands run automatically on agent events. Quarantine moves the file."));
  }
  for (const file of [H(".cursor", "permissions.json"), H(".cursor", "cli-config.json")]) {
    if (exists(file) && /(\*|unrestricted)/.test(read(file))) items.push(item("ai-permission", "Cursor", path.basename(file), file, "high", "quarantine-file", "Cursor permission allowlist with wildcard/unrestricted entries."));
  }

  // --- Browser extensions ---
  const chromeBases = platform === "darwin"
    ? [H("Library", "Application Support", "Google", "Chrome"), H("Library", "Application Support", "Microsoft Edge")]
    : platform === "win32"
    ? [H("AppData", "Local", "Google", "Chrome", "User Data"), H("AppData", "Local", "Microsoft", "Edge", "User Data")]
    : [H(".config", "google-chrome"), H(".config", "microsoft-edge"), H(".config", "chromium")];
  for (const base of chromeBases) for (const profile of list(base)) {
    const extDir = path.join(base, profile, "Extensions");
    for (const id of list(extDir)) items.push(item("browser-extension", path.basename(base), id, path.join(extDir, id), "high", "quarantine-dir", "Browser extension: can read/modify pages and sessions. Quarantine moves it; browser must be closed."));
  }
  const ffBase = platform === "darwin" ? H("Library", "Application Support", "Firefox", "Profiles") : platform === "win32" ? H("AppData", "Roaming", "Mozilla", "Firefox", "Profiles") : H(".mozilla", "firefox");
  for (const profile of list(ffBase)) { const extDir = path.join(ffBase, profile, "extensions"); for (const f of list(extDir)) items.push(item("browser-extension", "Firefox", f, path.join(extDir, f), "high", "quarantine-file", "Firefox extension. Quarantine moves the file; browser must be closed.")); }

  // --- SSH ---
  const ssh = H(".ssh");
  for (const f of list(ssh)) {
    const p = path.join(ssh, f);
    if (/^id_(rsa|ed25519|ecdsa|dsa)$/.test(f) || /\.pem$/.test(f)) items.push(item("ssh-key", "SSH", f, p, "critical", "quarantine-file", "SSH private key (contents never read into report). Quarantine moves it with restricted permissions; rotate/revoke on servers."));
    else if (f === "authorized_keys") { const n = read(p).split("\n").filter(l => l.trim() && !l.startsWith("#")).length; items.push(item("ssh-authorized", "SSH", `${n} authorized key(s)`, p, n ? "high" : "low", "quarantine-file", "Keys allowed to log in as you. Quarantine moves the file, disabling key login.")); }
    else if (f === "config") { const hosts = [...read(p).matchAll(/^Host\s+(.+)$/gm)].map(m => m[1].trim()); if (hosts.length) items.push(item("ssh-host", "SSH", hosts.join(", "), p, "medium", "detected-only", "Configured SSH hosts (names only).", [], undefined, "Review hosts; quarantine the config manually if unrecognised.")); }
  }

  // --- Cloud CLI credentials (names only) ---
  const awsCred = H(".aws", "credentials");
  if (exists(awsCred)) { const profiles = [...read(awsCred).matchAll(/^\[(.+)\]/gm)].map(m => m[1]); items.push(item("cloud-profile", "AWS", profiles.join(", ") || "default", awsCred, "critical", "quarantine-file", "AWS credentials file present (values never read into report). Quarantine moves it; rotate keys in IAM.")); }
  const gcp = H(".config", "gcloud");
  if (isDir(gcp)) items.push(item("cloud-profile", "GCP", "gcloud config", gcp, "critical", "quarantine-dir", "Google Cloud CLI credentials/config. Quarantine moves the directory; revoke sessions in Google account."));
  const azure = H(".azure");
  if (isDir(azure)) items.push(item("cloud-profile", "Azure", "azure config", azure, "critical", "quarantine-dir", "Azure CLI credentials/config. Quarantine moves the directory; revoke sessions in Entra ID."));
  if (exists(H(".kube", "config"))) items.push(item("cloud-profile", "Kubernetes", "kubeconfig", H(".kube", "config"), "critical", "quarantine-file", "Kubernetes cluster credentials. Quarantine moves it; rotate cluster credentials."));

  // --- Git + registries ---
  const gitconfig = H(".gitconfig");
  if (exists(gitconfig) && /credential/.test(read(gitconfig))) items.push(item("git-credential", "Git", "credential helper configured", gitconfig, "high", "detected-only", "Git may store/retrieve credentials via helper.", [], undefined, "Run: git credential-manager erase / review helper; rotate tokens on host."));
  if (exists(H(".git-credentials"))) items.push(item("git-credential", "Git", ".git-credentials (plaintext store)", H(".git-credentials"), "critical", "quarantine-file", "Plaintext stored git credentials. Quarantine moves it; rotate every token inside via provider."));
  for (const [f, label] of [[".npmrc", "npm"], [".pypirc", "PyPI"], [".docker/config.json", "Docker registry"]] as const) {
    const p = H(...f.split("/"));
    if (exists(p) && /(token|password|auth)/i.test(read(p))) items.push(item("registry-token", label, f, p, "critical", "quarantine-file", `${label} registry credential present (value never printed). Quarantine moves file; revoke token at registry.`));
  }

  // --- Env / dotfile secret references (names only, detected-only) ---
  for (const f of [".env", ".env.local", ".bashrc", ".zshrc", ".profile", ".bash_profile"]) {
    for (const p of [H(f), P(f)]) {
      if (!exists(p)) continue;
      const names = [...read(p).matchAll(/(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=/g)].map(m => m[1]).filter(n => SECRET_NAME.test(n));
      if (names.length) items.push(item("env-secret", "Shell/dotfiles", f, p, "high", "detected-only", "Secret-bearing variables referenced (names only, values never read into report).", names, undefined, "Rotate each named credential at its provider; then update the file."));
    }
  }

  // --- Scheduled / startup ---
  scanDirItems(items, H(".config", "systemd", "user"), "scheduled", "systemd user", "high", "User service/timer: runs automatically. Quarantine moves the unit; run systemctl --user daemon-reload after.");
  if (platform === "darwin") scanDirItems(items, H("Library", "LaunchAgents"), "scheduled", "launchd", "high", "LaunchAgent: runs at login. Quarantine moves the plist; log out/in or launchctl unload.");
  const crontab = H(".crontab");
  if (exists(crontab)) items.push(item("scheduled", "cron", ".crontab", crontab, "high", "quarantine-file", "Scheduled commands. Quarantine moves the file."));

  // --- VPN profiles ---
  scanDirItems(items, H(".config", "openvpn"), "vpn", "OpenVPN", "medium", "VPN profile/config. Quarantine moves it.");
  scanDirItems(items, H(".config", "wireguard"), "vpn", "WireGuard", "high", "WireGuard config may contain private keys (never printed). Quarantine moves it; rotate keys.");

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

  for (const it of items) if (exists(it.location) && !isDir(it.location)) hashes[it.location] = sha256(read(it.location));
  const riskCounts: Record<Risk, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  const counts: Record<string, number> = {};
  for (const it of items) { riskCounts[it.risk]++; counts[it.category] = (counts[it.category] || 0) + 1; }
  const verdict = riskCounts.critical ? "CRITICAL-EXPOSURE" : riskCounts.high ? "HIGH-EXPOSURE" : items.length ? "REVIEW" : "CLEAN";
  const credNames = [...new Set(items.flatMap(i => i.credentialNames))].sort();
  const rotationChecklist = [
    ...credNames.map(n => `Rotate/revoke credential ${n} at its provider (value was never printed).`),
    ...(counts["ssh-key"] ? ["Remove quarantined SSH public keys from servers' authorized_keys and issue fresh keys."] : []),
    ...(counts["cloud-profile"] ? ["Revoke cloud CLI sessions/tokens (AWS IAM, Google account, Entra ID) and re-login with MFA."] : []),
    ...(counts["registry-token"] ? ["Revoke npm/PyPI/Docker registry tokens and issue scoped replacements."] : []),
    ...(counts["browser-extension"] ? ["Review browser extension permissions; change passwords for sessions extensions could read."] : []),
    "Re-enable items one by one with restore --only <id>, verifying each is recognised and needed.",
  ];
  return { generatedAt: new Date().toISOString(), home, project, verdict, counts, riskCounts, items, rotationChecklist, inputHashes: hashes, disclaimer: DISCLAIMER };
}

export function quarantineDir(home: string) { return path.join(home, ".access-quarantine", "quarantine"); }

// --- Atomic private writes, identity + hash verification ---
function fsyncDir(dir: string) { try { const fd = fs.openSync(dir, "r"); fs.fsyncSync(fd); fs.closeSync(fd); } catch {} }
function writeAtomic(file: string, data: string, mode = 0o600) {
  const tmp = `${file}.tmp-${process.pid}-${randomUUID()}`;
  const fd = fs.openSync(tmp, "w", mode);
  try { fs.writeFileSync(fd, data); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, file); try { fs.chmodSync(file, mode); } catch {} fsyncDir(path.dirname(file));
}
function kindOf(p: string): "file" | "dir" | "symlink" { const st = fs.lstatSync(p); return st.isSymbolicLink() ? "symlink" : st.isDirectory() ? "dir" : "file"; }
function hashPath(p: string): string {
  const k = kindOf(p);
  if (k === "symlink") return sha256(`symlink:${fs.readlinkSync(p)}`);
  if (k === "file") return sha256(fs.readFileSync(p));
  const entries: string[] = [];
  const walk = (d: string, rel: string) => { for (const n of list(d)) { const c = path.join(d, n); const r = rel ? `${rel}/${n}` : n; const ck = kindOf(c); entries.push(`${r} ${ck} ${fs.lstatSync(c).mode & 0o7777} ${ck === "dir" ? "" : hashPath(c)}`); if (ck === "dir") walk(c, r); } };
  walk(p, ""); return sha256(entries.join("\n"));
}
function capture(p: string) { const st = fs.lstatSync(p); return { kind: kindOf(p), mode: st.mode & 0o7777, identity: { dev: st.dev, ino: st.ino }, hash: hashPath(p) }; }
function verifyUnchanged(p: string, cap: ReturnType<typeof capture>, what: string) {
  let now: ReturnType<typeof capture>;
  try { now = capture(p); } catch { throw new Error(`${what} vanished before action; failing closed.`); }
  if (now.identity.dev !== cap.identity.dev || now.identity.ino !== cap.identity.ino || now.hash !== cap.hash)
    throw new Error(`${what} changed since journal was written; failing closed, nothing done to it.`);
}
function moveVerified(src: string, dst: string, cap: ReturnType<typeof capture>) {
  try { fs.renameSync(src, dst); }
  catch (e: any) {
    if (e.code !== "EXDEV") throw e;
    fs.cpSync(src, dst, { recursive: true, dereference: false, preserveTimestamps: true });
    if (hashPath(dst) !== cap.hash) { fs.rmSync(dst, { recursive: true, force: true }); throw new Error("Copy verification failed; original left in place."); }
    fs.rmSync(src, { recursive: true });
  }
  if (hashPath(dst) !== cap.hash) throw new Error("Post-move hash verification failed.");
  try { fs.chmodSync(dst, cap.mode); } catch {}
}
const deepEqual = (a: any, b: any) => JSON.stringify(a) === JSON.stringify(b);
function extractFragment(j: any, it: Item): unknown {
  const jp = it.jsonPath || (it.jsonKeys?.[0] === "hooks" ? ["hooks"] : it.jsonKeys?.[0] === "permissions.allow" ? ["permissions", "allow"] : it.jsonKeys?.[0] === "permissions.defaultMode" ? ["permissions", "defaultMode"] : it.jsonKeys?.[0]?.startsWith("mcpServers.") ? ["mcpServers", it.name] : []);
  if (jp.length === 2 && jp[0] !== "permissions") return j?.[jp[0]]?.[jp[1]];
  if (jp[0] === "hooks") return j?.hooks;
  if (jp[0] === "permissions" && jp[1] === "allow") return (j?.permissions?.allow || []).filter((x: string) => x === it.name);
  if (jp[0] === "permissions" && jp[1] === "defaultMode") return j?.permissions?.defaultMode;
  return undefined;
}
function stripFragment(j: any, it: Item) {
  const jp = it.jsonPath || [];
  if (jp.length === 2 && jp[0] !== "permissions" && j[jp[0]]) delete j[jp[0]][jp[1]];
  else if (jp[0] === "hooks") delete j.hooks;
  else if (jp[0] === "permissions" && jp[1] === "allow" && j.permissions) j.permissions.allow = (j.permissions.allow || []).filter((x: string) => x !== it.name);
  else if (jp[0] === "permissions" && jp[1] === "defaultMode" && j.permissions) delete j.permissions.defaultMode;
}
/** Per-key merge into current JSON. Throws on conflict; never touches unrelated keys. */
function mergeFragment(j: any, mi: ManifestItem) {
  const jp = mi.jsonPath || (mi.jsonKeys?.[0] === "hooks" ? ["hooks"] : mi.jsonKeys?.[0] === "permissions.allow" ? ["permissions", "allow"] : mi.jsonKeys?.[0] === "permissions.defaultMode" ? ["permissions", "defaultMode"] : ["mcpServers", mi.name]);
  const frag = mi.restoreFragment;
  if (frag === undefined) throw new Error(`No recorded fragment for ${mi.id}; refusing whole-file restore.`);
  if (jp.length === 2 && jp[0] !== "permissions") {
    j[jp[0]] = j[jp[0]] || {};
    if (jp[1] in j[jp[0]] && !deepEqual(j[jp[0]][jp[1]], frag)) throw new Error(`Conflict: ${jp[0]}.${jp[1]} was re-added with different content; preserving current value.`);
    j[jp[0]][jp[1]] = frag;
  } else if (jp[0] === "hooks") {
    j.hooks = j.hooks || {};
    for (const [k, v] of Object.entries<any>(frag as any)) {
      if (k in j.hooks && !deepEqual(j.hooks[k], v)) throw new Error(`Conflict: hooks.${k} changed since quarantine; preserving current value.`);
      j.hooks[k] = v;
    }
  } else if (jp[0] === "permissions" && jp[1] === "allow") {
    j.permissions = j.permissions || {}; const cur: string[] = j.permissions.allow || [];
    j.permissions.allow = [...cur, ...(frag as string[]).filter(x => !cur.includes(x))];
  } else if (jp[0] === "permissions" && jp[1] === "defaultMode") {
    j.permissions = j.permissions || {};
    if (j.permissions.defaultMode !== undefined && j.permissions.defaultMode !== frag) throw new Error("Conflict: permissions.defaultMode changed since quarantine; preserving current value.");
    j.permissions.defaultMode = frag;
  } else throw new Error(`Unknown JSON path for ${mi.id}; refusing restore.`);
}

export function panic(report: Report, opts: { apply?: boolean; only?: string[]; all?: boolean; now?: string } = {}): { manifest: Manifest; dryRun: boolean; planned: Item[] } {
  if (opts.only?.length) { const known = new Set(report.items.map(i => i.id)); const bad = opts.only.filter(id => !known.has(id)); if (bad.length) throw new Error(`Unknown item id(s): ${bad.join(", ")}; nothing changed.`); }
  const planned = report.items.filter(i => i.action !== "detected-only" && (!opts.only?.length || opts.only.includes(i.id)));
  const stamp = (opts.now || new Date().toISOString()).replace(/[:.]/g, "-");
  const manifest: Manifest = { id: stamp, createdAt: new Date().toISOString(), home: report.home, items: [], audit: [], status: "planned", disclaimer: DISCLAIMER };
  if (!opts.apply) { manifest.items = planned.map(i => ({ ...i, status: "planned" as ItemStatus })); manifest.audit.push("dry-run: nothing changed"); return { manifest, dryRun: true, planned }; }
  if (!opts.all && !opts.only?.length) throw new Error("Refusing to apply without --all or --only <id>.");
  const base = quarantineDir(report.home); const dir = path.join(base, stamp);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(path.dirname(base), 0o700); fs.chmodSync(base, 0o700); fs.chmodSync(dir, 0o700); } catch {}

  // Pre-action capture + journal/receipt BEFORE any mutation.
  const groups = new Map<string, ManifestItem[]>();
  for (const it of planned) {
    const mi: ManifestItem = { ...it, status: "planned", appliedAt: new Date().toISOString() };
    manifest.items.push(mi);
    const key = `${it.action === "strip-json-keys" ? "strip" : "move"}:${it.location}`;
    groups.set(key, [...(groups.get(key) || []), mi]);
  }
  const captures = new Map<string, ReturnType<typeof capture>>();
  for (const [key, mis] of groups) {
    const loc = mis[0].location;
    try {
      const cap = capture(loc); captures.set(key, cap);
      const backup = path.join(dir, `${mis[0].id}-${path.basename(loc)}`);
      for (const mi of mis) { mi.backup = backup; mi.originalHash = cap.hash; mi.mode = cap.mode; mi.kind = mis[0].action === "strip-json-keys" ? "json" : cap.kind; mi.identity = cap.identity; }
      if (mis[0].action === "strip-json-keys") {
        if (cap.kind !== "file") throw new Error("Refusing to strip JSON through a symlink/non-file.");
        const j = JSON.parse(read(loc));
        for (const mi of mis) mi.restoreFragment = extractFragment(j, mi);
      }
    } catch (e: any) { for (const mi of mis) { mi.status = "failed"; mi.error = redactText(e.message); } manifest.audit.push(`FAILED pre-action ${mis.map(m => m.id).join(",")}: ${redactText(e.message)}`); }
  }
  writeAtomic(path.join(dir, "journal.json"), JSON.stringify({ phase: "pre-action", ...manifest }, null, 2));
  const saveReceipt = () => { writeAtomic(path.join(dir, "manifest.json"), JSON.stringify(manifest, null, 2)); writeAtomic(path.join(dir, "journal.json"), JSON.stringify({ phase: "receipt", ...manifest }, null, 2)); };

  for (const [key, mis] of groups) {
    if (mis[0].status === "failed") continue;
    const loc = mis[0].location; const cap = captures.get(key)!;
    try {
      verifyUnchanged(loc, cap, loc);
      if (mis[0].action === "strip-json-keys") {
        // Private verified backup first, then atomic strip preserving mode.
        writeAtomic(mis[0].backup!, read(loc), 0o600);
        if (sha256(read(mis[0].backup!)) !== cap.hash) throw new Error("Backup hash verification failed; config left untouched.");
        const j = JSON.parse(read(loc));
        for (const mi of mis) stripFragment(j, mi);
        writeAtomic(loc, JSON.stringify(j, null, 2) + "\n", cap.mode);
        const after = JSON.parse(read(loc));
        for (const mi of mis) if (extractFragment(after, mi) !== undefined && !(mi.jsonPath?.[1] === "allow" && (extractFragment(after, mi) as string[]).length === 0)) throw new Error(`Strip verification failed for ${mi.id}.`);
      } else {
        moveVerified(loc, mis[0].backup!, cap);
      }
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
  fs.appendFileSync(path.join(base, "audit.log"), manifest.audit.map(a => `${manifest.createdAt} ${a}`).join("\n") + "\n", { mode: 0o600 });
  try { fs.chmodSync(path.join(base, "audit.log"), 0o600); } catch {}
  return { manifest, dryRun: false, planned };
}

export function restore(home: string, manifestId: string, only?: string[]): Manifest {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(manifestId) || manifestId.includes("..")) throw new Error("Invalid manifest id; refusing restore.");
  const dir = path.join(quarantineDir(home), manifestId);
  const manifest: Manifest = JSON.parse(read(path.join(dir, "manifest.json")) || "null");
  if (!manifest) throw new Error(`Manifest ${manifestId} not found.`);
  if (only?.length) { const known = new Set(manifest.items.map(i => i.id)); const bad = only.filter(id => !known.has(id)); if (bad.length) throw new Error(`Unknown item id(s): ${bad.join(", ")}; nothing restored.`); }
  const selected = manifest.items.filter(mi => !only?.length || only.includes(mi.id));
  // Pre-action restore journal before any mutation.
  writeAtomic(path.join(dir, `restore-journal-${Date.now()}.json`), JSON.stringify({ phase: "pre-restore", manifestId, only: only || "all", planned: selected.map(i => i.id), at: new Date().toISOString() }, null, 2));
  const failures: string[] = []; const movedBackups = new Set<string>();
  const save = () => writeAtomic(path.join(dir, "manifest.json"), JSON.stringify(manifest, null, 2));
  for (const mi of selected) {
    if (mi.status === "restored") { manifest.audit.push(`restore skipped ${mi.id}: already restored`); continue; }
    try {
      if (!mi.backup || !path.resolve(mi.backup).startsWith(path.resolve(dir) + path.sep)) throw new Error("Backup path outside quarantine directory; refusing.");
      if (!path.isAbsolute(mi.location)) throw new Error("Recorded location is not absolute; refusing.");
      if (mi.action !== "strip-json-keys" && movedBackups.has(mi.backup) && exists(mi.location)) { mi.status = "restored"; manifest.audit.push(`restored ${mi.id} (shared backup already moved to ${mi.location})`); save(); continue; }
      if (!exists(mi.backup)) throw new Error("Backup missing; refusing.");
      const backupHash = mi.action === "strip-json-keys" ? sha256(read(mi.backup)) : hashPath(mi.backup);
      if (mi.originalHash && backupHash !== mi.originalHash) throw new Error("Backup hash mismatch; refusing restore, destination untouched.");
      fs.mkdirSync(path.dirname(mi.location), { recursive: true });
      if (mi.action === "strip-json-keys") {
        if (mi.restoreFragment === undefined) mi.restoreFragment = extractFragment(JSON.parse(read(mi.backup)), mi); // legacy manifests
        let current: any = {}; let mode = mi.mode ?? 0o600;
        if (exists(mi.location)) {
          if (kindOf(mi.location) !== "file") throw new Error("Current config is not a regular file; refusing merge.");
          mode = fs.lstatSync(mi.location).mode & 0o7777;
          try { current = JSON.parse(read(mi.location)); } catch { throw new Error("Current config is unparseable; refusing to overwrite later edits."); }
        }
        mergeFragment(current, mi); // per-key only; other stripped items stay stripped, later edits preserved
        writeAtomic(mi.location, JSON.stringify(current, null, 2) + "\n", mode);
        const verify = JSON.parse(read(mi.location));
        if (!deepEqual(extractFragment(verify, mi), mi.jsonPath?.[1] === "allow" ? (mi.restoreFragment as string[]) : mi.restoreFragment) && mi.jsonPath?.[1] !== "allow") throw new Error("Restore verification failed.");
      } else {
        if (exists(mi.location)) throw new Error(`Refusing to overwrite existing ${mi.location}.`);
        const cap = capture(mi.backup);
        moveVerified(mi.backup, mi.location, cap); movedBackups.add(mi.backup);
        if (mi.originalHash && hashPath(mi.location) !== mi.originalHash) throw new Error("Restored hash verification failed.");
        if (mi.mode !== undefined) try { fs.chmodSync(mi.location, mi.mode); } catch {}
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
}

export function status(home: string) {
  const base = quarantineDir(home);
  return list(base).filter(d => isDir(path.join(base, d))).map(id => {
    const m: Manifest = parseJson(path.join(base, id, "manifest.json")) || { items: [] };
    return { id, items: m.items?.length || 0, status: m.status || null, restoredAt: m.restoredAt || null };
  });
}

export function renderMarkdown(r: Report): string {
  const lines = [`# Machine Access Report`, ``, `Generated: ${r.generatedAt}`, `Verdict: **${r.verdict}**`, ``,
    `Critical ${r.riskCounts.critical} · High ${r.riskCounts.high} · Medium ${r.riskCounts.medium} · Low ${r.riskCounts.low}`, ``,
    `| ID | Risk | Category | Agent | Name | Location | Action |`, `|---|---|---|---|---|---|---|`];
  for (const i of r.items) lines.push(`| ${i.id} | ${i.risk} | ${i.category} | ${i.agent} | ${i.name.replace(/\|/g, "\\|")} | ${i.location} | ${i.action} |`);
  lines.push(``, `## Details`, ``);
  for (const i of r.items) lines.push(`- **${i.id} ${i.name}** (${i.risk}) — ${i.detail}${i.credentialNames.length ? ` Credential names: ${i.credentialNames.join(", ")}.` : ""}${i.manual ? ` Manual: ${i.manual}` : ""}`);
  lines.push(``, `## Rotation checklist`, ``, ...r.rotationChecklist.map(c => `- [ ] ${c}`), ``, `Secret values, command arguments and URL query/userinfo are never printed in this report.`, ``, `> ${DISCLAIMER}`);
  return lines.join("\n") + "\n";
}
export function renderHtml(r: Report): string {
  const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  const rows = r.items.map(i => `<tr><td>${i.id}</td><td>${i.risk}</td><td>${esc(i.category)}</td><td>${esc(i.agent)}</td><td>${esc(i.name)}</td><td>${esc(i.location)}</td><td>${i.action}</td></tr>`).join("");
  return `<!doctype html><html><head><meta charset="utf-8"><title>Machine Access Report</title><style>body{font-family:system-ui;margin:2rem}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.4rem}</style></head><body><h1>Machine Access Report</h1><p>Verdict: <strong>${r.verdict}</strong> · ${r.generatedAt}</p><table><tr><th>ID</th><th>Risk</th><th>Category</th><th>Agent</th><th>Name</th><th>Location</th><th>Action</th></tr>${rows}</table><h2>Rotation checklist</h2><ul>${r.rotationChecklist.map(c => `<li>${esc(c)}</li>`).join("")}</ul><p>Secret values, command arguments and URL query/userinfo are never printed.</p><p><strong>${DISCLAIMER}</strong></p></body></html>\n`;
}
