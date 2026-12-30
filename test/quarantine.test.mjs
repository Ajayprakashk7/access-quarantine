import test from "node:test"; import assert from "node:assert/strict";
import * as fs from "node:fs"; import * as os from "node:os"; import * as path from "node:path";
import { scan, panic, restore, status, renderMarkdown, renderHtml } from "../dist/index.js";
const FIX = new URL("../examples/fake-home/", import.meta.url).pathname;
function copyFixture() { const d = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "aq-")); fs.cpSync(FIX, d, { recursive: true }); return d; }
const scanFix = (home) => scan({ home, project: path.join(home, "project"), platform: "linux", docker: "abc img --privileged -v /:/host\ndef img normal", processes: "123 claude --mcp\n456 unrelated-daemon" });
test("scan finds AI MCP across agents", () => { const r = scanFix(copyFixture()); const agents = new Set(r.items.filter(i=>i.category==="ai-mcp").map(i=>i.agent)); for (const a of ["Claude Code","Codex","Cursor","Gemini CLI","Windsurf"]) assert.ok(agents.has(a), a); });
test("overbroad permission critical", () => { const r = scanFix(copyFixture()); assert.ok(r.items.some(i=>i.name==="Bash(python:*)"&&i.risk==="critical")); });
test("bypassPermissions critical", () => { const r = scanFix(copyFixture()); assert.ok(r.items.some(i=>i.name==="bypassPermissions")); });
test("hooks inventoried", () => { const r = scanFix(copyFixture()); assert.ok(r.items.some(i=>i.category==="ai-hook")); });
test("skills and plugins", () => { const r = scanFix(copyFixture()); assert.ok(r.counts["ai-skill"]>=1 && r.counts["ai-plugin"]>=1); });
test("shell-pipe MCP critical", () => { const r = scanFix(copyFixture()); assert.ok(r.items.some(i=>i.name==="shell-pipe"&&i.risk==="critical")); });
test("browser extensions chrome+firefox", () => { const r = scanFix(copyFixture()); assert.ok(r.counts["browser-extension"]>=2); });
test("ssh key critical, authorized, hosts", () => { const r = scanFix(copyFixture()); assert.ok(r.counts["ssh-key"]===1 && r.counts["ssh-authorized"]===1 && r.counts["ssh-host"]===1); });
test("cloud profiles aws/gcp/azure/k8s", () => { const r = scanFix(copyFixture()); assert.ok(r.counts["cloud-profile"]>=4); });
test("aws profile names listed", () => { const r = scanFix(copyFixture()); assert.ok(r.items.some(i=>i.agent==="AWS"&&i.name.includes("prod"))); });
test("git credential helper + plaintext", () => { const r = scanFix(copyFixture()); assert.ok(r.counts["git-credential"]>=2); });
test("registry tokens npm/pypi/docker", () => { const r = scanFix(copyFixture()); assert.ok(r.counts["registry-token"]>=3); });
test("env secret names only", () => { const r = scanFix(copyFixture()); const e=r.items.find(i=>i.category==="env-secret"); assert.ok(e.credentialNames.includes("OPENAI_API_KEY")); assert.equal(e.action,"detected-only"); });
test("scheduled systemd+cron", () => { const r = scanFix(copyFixture()); assert.ok(r.counts["scheduled"]>=2); });
test("vpn openvpn+wireguard", () => { const r = scanFix(copyFixture()); assert.ok(r.counts["vpn"]>=2); });
test("docker risky critical detected-only", () => { const r = scanFix(copyFixture()); assert.ok(r.items.some(i=>i.category==="docker"&&i.risk==="critical"&&i.action==="detected-only")); });
test("process list only agent-like", () => { const r = scanFix(copyFixture()); assert.equal(r.counts["process"],1); });
test("global tool detected", () => { const r = scanFix(copyFixture()); assert.ok(r.counts["global-tool"]>=1); });
test("verdict critical exposure", () => { assert.equal(scanFix(copyFixture()).verdict,"CRITICAL-EXPOSURE"); });
test("secret values never in report", () => { const r = scanFix(copyFixture()); const s=JSON.stringify(r)+renderMarkdown(r)+renderHtml(r); for (const v of ["FAKEVALUE","FAKESECRET","FAKENPMTOKEN","sk-FAKE","ghp_FAKE","FAKETOKEN"]) assert.ok(!s.includes(v), v); });
test("rotation checklist names credentials", () => { const r = scanFix(copyFixture()); assert.ok(r.rotationChecklist.some(c=>c.includes("OPENAI_API_KEY"))); });
test("clean home is CLEAN", () => { const d=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),"aq-")); assert.equal(scan({home:d,project:d,platform:"linux"}).verdict,"CLEAN"); });
test("panic dry-run changes nothing", () => { const h=copyFixture(); const before=fs.readFileSync(path.join(h,".ssh/id_ed25519"),"utf8"); const res=panic(scanFix(h),{}); assert.equal(res.dryRun,true); assert.equal(fs.readFileSync(path.join(h,".ssh/id_ed25519"),"utf8"),before); assert.ok(!fs.existsSync(path.join(h,".access-quarantine"))); });
test("panic apply without all/only refuses", () => { const h=copyFixture(); assert.throws(()=>panic(scanFix(h),{apply:true}),/Refusing/); });
test("panic apply all quarantines files", () => { const h=copyFixture(); const res=panic(scanFix(h),{apply:true,all:true,now:"2026-12-30T00:00:00Z"}); assert.ok(!fs.existsSync(path.join(h,".ssh/id_ed25519"))); assert.ok(!fs.existsSync(path.join(h,".aws/credentials"))); assert.ok(res.manifest.items.length>10); });
test("strip-json-keys removes MCP but keeps file", () => { const h=copyFixture(); panic(scanFix(h),{apply:true,all:true,now:"2026-12-30T00:00:01Z"}); const j=JSON.parse(fs.readFileSync(path.join(h,".claude/settings.json"),"utf8")); assert.deepEqual(j.mcpServers,{}); assert.ok(!j.hooks); assert.ok(!j.permissions.allow.includes("Bash(python:*)")); assert.ok(j.permissions.allow.includes("Bash(ls:*)")); });
test("restore round-trip", () => { const h=copyFixture(); const res=panic(scanFix(h),{apply:true,all:true,now:"2026-12-30T00:00:02Z"}); restore(h,res.manifest.id); assert.ok(fs.existsSync(path.join(h,".ssh/id_ed25519"))); const j=JSON.parse(fs.readFileSync(path.join(h,".claude/settings.json"),"utf8")); assert.ok(j.mcpServers.github); });
test("per-item only quarantine", () => { const h=copyFixture(); const r=scanFix(h); const ssh=r.items.find(i=>i.category==="ssh-key"); panic(r,{apply:true,only:[ssh.id],now:"2026-12-30T00:00:03Z"}); assert.ok(!fs.existsSync(path.join(h,".ssh/id_ed25519"))); assert.ok(fs.existsSync(path.join(h,".aws/credentials"))); });
test("per-item restore only", () => { const h=copyFixture(); const r=scanFix(h); const res=panic(r,{apply:true,all:true,now:"2026-12-30T00:00:04Z"}); const ssh=res.manifest.items.find(i=>i.category==="ssh-key"); restore(h,res.manifest.id,[ssh.id]); assert.ok(fs.existsSync(path.join(h,".ssh/id_ed25519"))); assert.ok(!fs.existsSync(path.join(h,".aws/credentials"))); });
test("manifest + audit log written with hashes", () => { const h=copyFixture(); const res=panic(scanFix(h),{apply:true,all:true,now:"2026-12-30T00:00:05Z"}); const m=JSON.parse(fs.readFileSync(path.join(h,".access-quarantine/quarantine",res.manifest.id,"manifest.json"),"utf8")); assert.ok(m.items.some(i=>i.originalHash)); assert.ok(fs.existsSync(path.join(h,".access-quarantine/quarantine/audit.log"))); });
test("status lists manifests", () => { const h=copyFixture(); panic(scanFix(h),{apply:true,all:true,now:"2026-12-30T00:00:06Z"}); assert.equal(status(h).length,1); });
test("restore refuses overwrite", () => { const h=copyFixture(); const r=scanFix(h); const ssh=r.items.find(i=>i.category==="ssh-key"); const res=panic(r,{apply:true,only:[ssh.id],now:"2026-12-30T00:00:07Z"}); fs.writeFileSync(path.join(h,".ssh/id_ed25519"),"new"); assert.throws(()=>restore(h,res.manifest.id),/overwrite/); });
test("detected-only never quarantined", () => { const h=copyFixture(); panic(scanFix(h),{apply:true,all:true,now:"2026-12-30T00:00:08Z"}); assert.ok(fs.existsSync(path.join(h,".env"))); });
test("markdown report has verdict+checklist", () => { const md=renderMarkdown(scanFix(copyFixture())); assert.ok(md.includes("CRITICAL-EXPOSURE")&&md.includes("Rotation checklist")); });
test("html report renders", () => { assert.ok(renderHtml(scanFix(copyFixture())).includes("<table>")); });
test("input hashes NOT published (credential fingerprint oracle)", () => { const r=scanFix(copyFixture()); assert.equal(Object.keys(r.inputHashes).length,0); });
test("ids unique", () => { const r=scanFix(copyFixture()); assert.equal(new Set(r.items.map(i=>i.id)).size,r.items.length); });
test("unparseable config quarantinable", () => { const h=copyFixture(); fs.writeFileSync(path.join(h,".cursor/mcp.json"),"{bad"); const r=scanFix(h); assert.ok(r.items.some(i=>i.name.includes("unparseable"))); });
test("codex weakened approval critical", () => { const r=scanFix(copyFixture()); assert.ok(r.items.some(i=>i.agent==="Codex"&&i.risk==="critical")); });
test("remote MCP high", () => { const r=scanFix(copyFixture()); assert.ok(r.items.some(i=>i.name==="remote"&&i.risk==="high")); });
test("codex skills in .agents/skills", () => { const r=scanFix(copyFixture()); assert.ok(r.items.some(i=>i.name==="codex-skill")); });
test("devin + copilot MCP inventoried", () => { const r=scanFix(copyFixture()); assert.ok(r.items.some(i=>i.agent==="Devin Desktop")&&r.items.some(i=>i.agent==="VS Code Copilot")); });
test("cursor hooks + unrestricted permission", () => { const r=scanFix(copyFixture()); assert.ok(r.items.some(i=>i.agent==="Cursor"&&i.category==="ai-hook")); assert.ok(r.items.some(i=>i.agent==="Cursor"&&i.category==="ai-permission")); });

// --- Friday P0 regressions ---
test("P0 report never leaks MCP command args, URL query/userinfo, process or docker lines", () => {
  const h = copyFixture();
  fs.writeFileSync(path.join(h, ".cursor/mcp.json"), JSON.stringify({ mcpServers: {
    leaky: { command: "/usr/bin/runner", args: ["--api-key", "SECRETARGVALUE1", "--token=SECRETARGVALUE2"] },
    remote2: { url: "https://user:SECRETUSERINFO@mcp.example.invalid/sse?token=SECRETQUERYVALUE" },
  } }));
  const r = scan({ home: h, project: path.join(h, "project"), platform: "linux",
    processes: "999 claude --api-key SECRETPROCESSVALUE", docker: "abc123 img -e TOKEN=SECRETDOCKERVALUE --privileged" });
  const s = JSON.stringify(r) + renderMarkdown(r) + renderHtml(r);
  for (const v of ["SECRETARGVALUE1","SECRETARGVALUE2","SECRETUSERINFO","SECRETQUERYVALUE","SECRETPROCESSVALUE","SECRETDOCKERVALUE","/usr/bin/runner","/sse"])
    assert.ok(!s.includes(v), v);
  assert.ok(s.includes("mcp.example.invalid")); assert.ok(r.disclaimer.includes("does NOT revoke"));
});
test("P0 selective JSON restore merges per-key, preserves later edits, others stay stripped", () => {
  const h = copyFixture(); const r = scanFix(h);
  const res = panic(r, { apply: true, all: true, now: "2026-12-30T01:00:00Z" });
  const file = path.join(h, ".claude/settings.json");
  const j = JSON.parse(fs.readFileSync(file, "utf8")); j.laterEdit = { keep: true }; j.mcpServers.newServer = { command: "new" };
  fs.writeFileSync(file, JSON.stringify(j, null, 2));
  const gh = res.manifest.items.find(i => i.name === "github" && i.location === file);
  restore(h, res.manifest.id, [gh.id]);
  const after = JSON.parse(fs.readFileSync(file, "utf8"));
  assert.ok(after.mcpServers.github); assert.ok(after.mcpServers.newServer); assert.deepEqual(after.laterEdit, { keep: true });
  assert.ok(!after.mcpServers["shell-pipe"], "unselected server must stay stripped");
  assert.ok(!after.hooks, "unselected hooks must stay stripped");
});
test("P0 selective allowlist restore adds back only its entry", () => {
  const h = copyFixture(); const res = panic(scanFix(h), { apply: true, all: true, now: "2026-12-30T01:00:01Z" });
  const file = path.join(h, ".claude/settings.json");
  const perm = res.manifest.items.find(i => i.name === "Bash(python:*)");
  restore(h, res.manifest.id, [perm.id]);
  const after = JSON.parse(fs.readFileSync(file, "utf8"));
  assert.ok(after.permissions.allow.includes("Bash(python:*)")); assert.ok(after.permissions.allow.includes("Bash(ls:*)"));
  assert.deepEqual(after.mcpServers, {});
});
test("P0 restore conflict preserves later edit and fails closed", () => {
  const h = copyFixture(); const res = panic(scanFix(h), { apply: true, all: true, now: "2026-12-30T01:00:02Z" });
  const file = path.join(h, ".claude/settings.json");
  const j = JSON.parse(fs.readFileSync(file, "utf8")); j.permissions.defaultMode = "acceptEdits"; fs.writeFileSync(file, JSON.stringify(j));
  const dm = res.manifest.items.find(i => i.name === "bypassPermissions");
  assert.throws(() => restore(h, res.manifest.id, [dm.id]), /Partial restore/);
  assert.equal(JSON.parse(fs.readFileSync(file, "utf8")).permissions.defaultMode, "acceptEdits");
});
test("P0 journal+receipt written, private modes, manifest status complete", () => {
  const h = copyFixture(); const res = panic(scanFix(h), { apply: true, all: true, now: "2026-12-30T01:00:03Z" });
  const dir = path.join(h, ".access-quarantine/quarantine", res.manifest.id);
  const journal = JSON.parse(fs.readFileSync(path.join(dir, "journal.json"), "utf8"));
  assert.equal(journal.phase, "receipt"); assert.equal(res.manifest.status, "complete");
  assert.equal(fs.statSync(dir).mode & 0o777, 0o700);
  assert.equal(fs.statSync(path.join(dir, "manifest.json")).mode & 0o777, 0o600);
  assert.equal(fs.statSync(path.join(dir, "journal.json")).mode & 0o777, 0o600);
  assert.ok(journal.items.every(i => i.originalHash && i.identity));
});
test("P0 partial panic is explicit when a file vanishes after scan", () => {
  const h = copyFixture(); const r = scanFix(h); fs.rmSync(path.join(h, ".ssh/id_ed25519"));
  const res = panic(r, { apply: true, all: true, now: "2026-12-30T01:00:04Z" });
  assert.equal(res.manifest.status, "partial");
  assert.ok(res.manifest.items.some(i => i.status === "failed"));
  assert.ok(!fs.existsSync(path.join(h, ".aws/credentials")), "independent items still quarantined");
});
test("P0 unknown --only id changes nothing", () => {
  const h = copyFixture(); assert.throws(() => panic(scanFix(h), { apply: true, only: ["nope-1"] }), /Unknown/);
  assert.ok(fs.existsSync(path.join(h, ".ssh/id_ed25519"))); assert.ok(!fs.existsSync(path.join(h, ".access-quarantine")));
});
test("P0 tampered backup restore fails closed, destination untouched", () => {
  const h = copyFixture(); const r = scanFix(h); const ssh = r.items.find(i => i.category === "ssh-key");
  const res = panic(r, { apply: true, only: [ssh.id], now: "2026-12-30T01:00:05Z" });
  fs.appendFileSync(res.manifest.items[0].backup, "tamper");
  assert.throws(() => restore(h, res.manifest.id), /hash mismatch/);
  assert.ok(!fs.existsSync(path.join(h, ".ssh/id_ed25519")));
});
test("P0 manifest id traversal refused", () => { assert.throws(() => restore(copyFixture(), "../escape"), /Invalid manifest/); });
test("P0 file permissions preserved through quarantine and restore", () => {
  const h = copyFixture(); fs.chmodSync(path.join(h, ".aws/credentials"), 0o640);
  const res = panic(scanFix(h), { apply: true, all: true, now: "2026-12-30T01:00:06Z" });
  restore(h, res.manifest.id);
  assert.equal(fs.statSync(path.join(h, ".aws/credentials")).mode & 0o777, 0o640);
});
test("P0 symlink quarantined as link, target untouched", () => {
  const h = copyFixture(); const target = path.join(h, "real-key"); fs.writeFileSync(target, "REAL");
  fs.rmSync(path.join(h, ".ssh/id_ed25519")); fs.symlinkSync(target, path.join(h, ".ssh/id_ed25519"));
  const r = scanFix(h); const ssh = r.items.find(i => i.category === "ssh-key");
  const res = panic(r, { apply: true, only: [ssh.id], now: "2026-12-30T01:00:07Z" });
  assert.equal(fs.readFileSync(target, "utf8"), "REAL"); assert.ok(fs.lstatSync(res.manifest.items[0].backup).isSymbolicLink());
  restore(h, res.manifest.id); assert.ok(fs.lstatSync(path.join(h, ".ssh/id_ed25519")).isSymbolicLink());
});
