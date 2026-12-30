
import { createHash, randomUUID } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

export type Risk = "critical" | "high" | "medium" | "low";
export type Action = "quarantine-file" | "quarantine-dir" | "strip-json-keys" | "detected-only";
export interface Item {
  id: string; category: string; agent: string; name: string; location: string;
  risk: Risk; score: number; action: Action; detail: string;
  credentialNames: string[]; jsonKeys?: string[]; manual?: string;
}
export interface ScanOptions { home?: string; project?: string; platform?: string; processes?: string; docker?: string; }
export interface Report {
  generatedAt: string; home: string; project: string; verdict: string;
  counts: Record<string, number>; riskCounts: Record<Risk, number>;
  items: Item[]; rotationChecklist: string[]; inputHashes: Record<string, string>;
}
export interface ManifestItem extends Item { backup?: string; originalHash?: string; appliedAt?: string; }
export interface Manifest { id: string; createdAt: string; home: string; items: ManifestItem[]; audit: string[]; restoredAt?: string; }

const SECRET_NAME = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE|SESSION|COOKIE|API[_-]?KEY)/i;
export const sha256 = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");
const exists = (p: string) => { try { fs.lstatSync(p); return true; } catch { return false; } };
const isDir = (p: string) => { try { return fs.lstatSync(p).isDirectory(); } catch { return false; } };
const read = (p: string) => { try { return fs.readFileSync(p, "utf8"); } catch { return ""; } };
const list = (p: string) => { try { return fs.readdirSync(p).sort(); } catch { return [] as string[]; } };
let seq = 0;
function item(category: string, agent: string, name: string, location: string, risk: Risk, action: Action, detail: string, credentialNames: string[] = [], jsonKeys?: string[], manual?: string): Item {
  const score = { critical: 40, high: 25, medium: 12, low: 4 }[risk];
  return { id: `${category}-${++seq}`, category, agent, name, location, risk, score, action, detail, credentialNames: [...new Set(credentialNames)].sort(), jsonKeys, manual };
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
  const servers = j.mcpServers || j.mcp_servers || j.servers || {};
  for (const [name, cfg] of Object.entries<any>(servers)) {
    items.push(item("ai-mcp", agent, name, file, mcpRisk(cfg), "strip-json-keys",
      `MCP server via ${cfg?.command || cfg?.url || "unknown transport"}${cfg?.url ? " (remote)" : ""}. Quarantine strips it from config (backup kept).`,
      envNamesFromObject(cfg), [`mcpServers.${name}`]));
  }
  const perms: string[] = j.permissions?.allow || j.allow || [];
  for (const p of perms) if (OVERBROAD.some(r => r.test(String(p))))
    items.push(item("ai-permission", agent, String(p), file, "critical", "strip-json-keys", "Overbroad permission allowlist entry: equivalent to arbitrary code execution.", [], ["permissions.allow"]));
  if (j.hooks && Object.keys(j.hooks).length)
    items.push(item("ai-hook", agent, Object.keys(j.hooks).join(", "), file, "high", "strip-json-keys", "Hooks run shell commands automatically on agent events.", envNamesFromObject(j.hooks), ["hooks"]));
  if (j.permissions?.defaultMode === "bypassPermissions")
    items.push(item("ai-permission", agent, "bypassPermissions", file, "critical", "strip-json-keys", "Permission prompts bypassed entirely.", [], ["permissions.defaultMode"]));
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
    items.push(item("docker", "Docker", line.slice(0, 80), "docker ps", risky ? "critical" : "medium", "detected-only", risky ? "Container with host mount/socket: host-equivalent access." : "Running container.", [], undefined, "Stop with: docker stop <id> (not done automatically)."));
  }
  // --- Processes (list only) ---
  if (opts.processes) for (const line of opts.processes.split("\n").filter(Boolean)) {
    if (/(claude|codex|cursor|gemini|windsurf|mcp)/i.test(line)) items.push(item("process", "Running", line.trim().slice(0, 100), "ps", "medium", "detected-only", "Agent/MCP-looking process running. Never killed automatically.", [], undefined, "Stop manually or re-run panic --apply --kill-processes with explicit PIDs."));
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
  return { generatedAt: new Date().toISOString(), home, project, verdict, counts, riskCounts, items, rotationChecklist, inputHashes: hashes };
}

export function quarantineDir(home: string) { return path.join(home, ".access-quarantine", "quarantine"); }

export function panic(report: Report, opts: { apply?: boolean; only?: string[]; all?: boolean; now?: string } = {}): { manifest: Manifest; dryRun: boolean; planned: Item[] } {
  const planned = report.items.filter(i => i.action !== "detected-only" && (!opts.only?.length || opts.only.includes(i.id)));
  const stamp = (opts.now || new Date().toISOString()).replace(/[:.]/g, "-");
  const manifest: Manifest = { id: stamp, createdAt: new Date().toISOString(), home: report.home, items: [], audit: [] };
  if (!opts.apply) { manifest.items = planned.map(i => ({ ...i })); manifest.audit.push("dry-run: nothing changed"); return { manifest, dryRun: true, planned }; }
  if (!opts.all && !opts.only?.length) throw new Error("Refusing to apply without --all or --only <id>.");
  const dir = path.join(quarantineDir(report.home), stamp);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stripBackups = new Map<string, { backup: string; hash: string }>();
  for (const it of planned) {
    const mi: ManifestItem = { ...it, appliedAt: new Date().toISOString() };
    const backup = path.join(dir, `${it.id}-${path.basename(it.location)}`);
    try {
      if (it.action === "strip-json-keys") {
        const prior = stripBackups.get(it.location);
        const original = read(it.location);
        if (prior) { mi.backup = prior.backup; mi.originalHash = prior.hash; }
        else { mi.originalHash = sha256(original); fs.writeFileSync(backup, original, { mode: 0o600 }); mi.backup = backup; stripBackups.set(it.location, { backup, hash: mi.originalHash }); }
        const j = JSON.parse(original);
        for (const key of it.jsonKeys || []) {
          const parts = key.split(".");
          if (parts[0] === "mcpServers" && j.mcpServers) delete j.mcpServers[parts[1]];
          else if (key === "hooks") delete j.hooks;
          else if (key === "permissions.allow" && j.permissions) j.permissions.allow = (j.permissions.allow || []).filter((p: string) => !OVERBROAD.some(r => r.test(String(p))));
          else if (key === "permissions.defaultMode" && j.permissions) delete j.permissions.defaultMode;
        }
        fs.writeFileSync(it.location, JSON.stringify(j, null, 2) + "\n");
      } else if (exists(it.location)) {
        if (!isDir(it.location)) mi.originalHash = sha256(read(it.location));
        fs.renameSync(it.location, backup); mi.backup = backup;
        try { fs.chmodSync(backup, isDir(backup) ? 0o700 : 0o600); } catch {}
      }
      manifest.audit.push(`quarantined ${it.id} ${it.category} ${it.name} from ${it.location} sha256=${mi.originalHash || "dir"}`);
    } catch (e: any) { manifest.audit.push(`FAILED ${it.id}: ${e.message}`); }
    manifest.items.push(mi);
  }
  fs.writeFileSync(path.join(dir, "manifest.json"), JSON.stringify(manifest, null, 2), { mode: 0o600 });
  fs.appendFileSync(path.join(quarantineDir(report.home), "audit.log"), manifest.audit.map(a => `${manifest.createdAt} ${a}`).join("\n") + "\n", { mode: 0o600 });
  return { manifest, dryRun: false, planned };
}

export function restore(home: string, manifestId: string, only?: string[]): Manifest {
  const dir = path.join(quarantineDir(home), manifestId);
  const manifest: Manifest = JSON.parse(read(path.join(dir, "manifest.json")));
  const restoredStrip = new Set<string>();
  for (const mi of manifest.items) {
    if (only?.length && !only.includes(mi.id)) continue;
    if (!mi.backup || !exists(mi.backup)) { manifest.audit.push(`restore skipped ${mi.id}: no backup`); continue; }
    fs.mkdirSync(path.dirname(mi.location), { recursive: true });
    if (mi.action === "strip-json-keys") {
      if (restoredStrip.has(mi.location)) continue; restoredStrip.add(mi.location);
      const content = read(mi.backup);
      if (mi.originalHash && sha256(content) !== mi.originalHash) throw new Error(`Backup hash mismatch for ${mi.id}; refusing restore.`);
      fs.writeFileSync(mi.location, content);
    } else {
      if (exists(mi.location)) throw new Error(`Refusing to overwrite existing ${mi.location} while restoring ${mi.id}.`);
      fs.renameSync(mi.backup, mi.location);
    }
    manifest.audit.push(`restored ${mi.id} to ${mi.location}`);
  }
  manifest.restoredAt = new Date().toISOString();
  fs.writeFileSync(path.join(dir, "manifest.json"), JSON.stringify(manifest, null, 2), { mode: 0o600 });
  return manifest;
}

export function status(home: string) {
  const base = quarantineDir(home);
  return list(base).filter(d => isDir(path.join(base, d))).map(id => {
    const m: Manifest = parseJson(path.join(base, id, "manifest.json")) || { items: [] };
    return { id, items: m.items?.length || 0, restoredAt: m.restoredAt || null };
  });
}

export function renderMarkdown(r: Report): string {
  const lines = [`# Machine Access Report`, ``, `Generated: ${r.generatedAt}`, `Verdict: **${r.verdict}**`, ``,
    `Critical ${r.riskCounts.critical} · High ${r.riskCounts.high} · Medium ${r.riskCounts.medium} · Low ${r.riskCounts.low}`, ``,
    `| ID | Risk | Category | Agent | Name | Location | Action |`, `|---|---|---|---|---|---|---|`];
  for (const i of r.items) lines.push(`| ${i.id} | ${i.risk} | ${i.category} | ${i.agent} | ${i.name.replace(/\|/g, "\\|")} | ${i.location} | ${i.action} |`);
  lines.push(``, `## Details`, ``);
  for (const i of r.items) lines.push(`- **${i.id} ${i.name}** (${i.risk}) — ${i.detail}${i.credentialNames.length ? ` Credential names: ${i.credentialNames.join(", ")}.` : ""}${i.manual ? ` Manual: ${i.manual}` : ""}`);
  lines.push(``, `## Rotation checklist`, ``, ...r.rotationChecklist.map(c => `- [ ] ${c}`), ``, `Secret values are never printed in this report.`);
  return lines.join("\n") + "\n";
}
export function renderHtml(r: Report): string {
  const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  const rows = r.items.map(i => `<tr><td>${i.id}</td><td>${i.risk}</td><td>${esc(i.category)}</td><td>${esc(i.agent)}</td><td>${esc(i.name)}</td><td>${esc(i.location)}</td><td>${i.action}</td></tr>`).join("");
  return `<!doctype html><html><head><meta charset="utf-8"><title>Machine Access Report</title><style>body{font-family:system-ui;margin:2rem}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.4rem}</style></head><body><h1>Machine Access Report</h1><p>Verdict: <strong>${r.verdict}</strong> · ${r.generatedAt}</p><table><tr><th>ID</th><th>Risk</th><th>Category</th><th>Agent</th><th>Name</th><th>Location</th><th>Action</th></tr>${rows}</table><h2>Rotation checklist</h2><ul>${r.rotationChecklist.map(c => `<li>${esc(c)}</li>`).join("")}</ul><p>Secret values are never printed.</p></body></html>\n`;
}
