import test from "node:test"; import assert from "node:assert/strict";
import * as fs from "node:fs"; import * as os from "node:os"; import * as path from "node:path";
import { fixtureCli } from "./fixture-cli.mjs";
import { scan, panic, restore, verifyQuarantine, renderMarkdown, renderHtml } from "../dist/index.js";
const FIX = new URL("../examples/fake-home/", import.meta.url).pathname;
function copyFixture() { const d = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "aq-")); fs.cpSync(FIX, d, { recursive: true }); return d; }
const scanFix = (home) => scan({ home, project: path.join(home, "project"), platform: "linux" });
const cli = fixtureCli;

test("canary secrets raw/base64/url-encoded absent everywhere incl forced failure", () => {
  const h = copyFixture(); const canary = "CANARY-SECRET-7f3a9b2e-do-not-leak";
  const b64 = Buffer.from(canary).toString("base64"); const url = encodeURIComponent(canary);
  fs.writeFileSync(path.join(h, ".cursor/mcp.json"), JSON.stringify({ mcpServers: {
    leaky: { command: "runner", args: ["--api-key", canary, b64], env: { API_KEY: canary },
             url: `https://user:${url}@mcp.example.invalid/sse?token=${url}` } } }));
  const r = scanFix(h);
  const res = panic(r, { apply: true, all: true, now: "2026-12-30T03:00:00Z" });
  const dir = path.join(h, ".access-quarantine/quarantine", res.manifest.id);
  // forced failure: tamper a backup, restore must fail without leaking
  const ssh = res.manifest.items.find(i => i.category === "ssh-key");
  fs.appendFileSync(ssh.backup, "tamper");
  let err = ""; try { restore(h, res.manifest.id); } catch (e) { err = e.message; }
  const surfaces = JSON.stringify(r) + renderMarkdown(r) + renderHtml(r) + err
    + fs.readFileSync(path.join(dir, "manifest.json"), "utf8")
    + fs.readFileSync(path.join(dir, "journal.json"), "utf8")
    + fs.readFileSync(path.join(h, ".access-quarantine/quarantine/audit.log"), "utf8")
    + cli(h, "scan", "--home", h, "--project", path.join(h, "project"), "--no-live").out;
  for (const v of [canary, b64, url]) assert.ok(!surfaces.includes(v), `leaked ${v.slice(0,12)}`);
});
test("symlink outside/dangling/dir sentinel unchanged", () => {
  const h = copyFixture(); const outside = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "aq-out-"));
  const sentinel = path.join(outside, "sentinel.txt"); fs.writeFileSync(sentinel, "SENTINEL"); fs.chmodSync(sentinel, 0o600);
  fs.rmSync(path.join(h, ".ssh/id_ed25519")); fs.symlinkSync(sentinel, path.join(h, ".ssh/id_ed25519"));
  fs.symlinkSync(path.join(outside, "missing"), path.join(h, ".ssh/id_dangling"));
  fs.symlinkSync(outside, path.join(h, ".claude/skills/linked-skill"));
  const report=scanFix(h);
  assert.throws(()=>panic(report,{apply:true,all:true}),/coverage incomplete/);
  const selected=report.items.filter(i=>["id_ed25519","id_dangling","linked-skill"].includes(i.name)).map(i=>i.id);
  assert.equal(selected.length,3);
  const res=panic(report,{apply:true,only:selected,now:"2026-12-30T03:00:01Z"});
  assert.equal(fs.readFileSync(sentinel, "utf8"), "SENTINEL");
  assert.equal(fs.statSync(sentinel).mode & 0o777, 0o600);
  restore(h, res.manifest.id);
  assert.equal(fs.readFileSync(sentinel, "utf8"), "SENTINEL");
  assert.ok(fs.lstatSync(path.join(h, ".ssh/id_dangling")).isSymbolicLink());
});
test("relative quarantine in dir-a, restore attempt from dir-b writes nothing", () => {
  const a = copyFixture(); const b = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "aq-b-"));
  const res = panic(scanFix(a), { apply: true, all: true, now: "2026-12-30T03:00:02Z" });
  const before = fs.readdirSync(b);
  const r = cli(b, "restore", res.manifest.id, "--home", "relative-home");
  assert.equal(r.code, 2);
  assert.deepEqual(fs.readdirSync(b), before, "zero writes in dir-b");
  assert.ok(!fs.existsSync(path.join(a, ".ssh/id_ed25519")), "still quarantined");
  // canonical: same home via different relative path restores
  const rel = path.relative(b, a);
  assert.equal(cli(b, "restore", res.manifest.id, "--home", rel).code, 0);
  assert.ok(fs.existsSync(path.join(a, ".ssh/id_ed25519")));
});
test("stable IDs across scans and PWD; concurrent lock + idempotent repeat", () => {
  const h = copyFixture();
  const ids1 = scan({home:h,project:path.join(h,"project"),platform:process.platform,env:{}}).items.map(i=>i.id);
  const out = cli(h, "scan", "--home", ".", "--project", "project", "--no-live", "--json").out;
  const ids2 = JSON.parse(out).report.items.map(i => i.id);
  assert.deepEqual(ids1.sort(), ids2.sort());
  const r = scanFix(h); const ssh = r.items.find(i => i.category === "ssh-key");
  // lock present = concurrent operation refused, nothing changed
  fs.mkdirSync(path.join(h, ".access-quarantine/quarantine"), { recursive: true });
  fs.writeFileSync(path.join(h, ".access-quarantine/quarantine/.lock"), "99999");
  assert.throws(() => panic(r, { apply: true, only: [ssh.id] }), /lock/);
  assert.ok(fs.existsSync(path.join(h, ".ssh/id_ed25519")));
  fs.rmSync(path.join(h, ".access-quarantine/quarantine/.lock"));
  const res = panic(r, { apply: true, only: [ssh.id], now: "2026-12-30T03:00:03Z" });
  // repeat same selection: item gone, stale id rejected, state unchanged (idempotent outcome)
  assert.throws(() => panic(scanFix(h), { apply: true, only: [ssh.id] }), /stale|Unknown/);
  assert.equal(verifyQuarantine(h, res.manifest.id).ok, true);
});
test("Codex both transports, quoted keys, per-server strip preserves unrelated", () => {
  const h = copyFixture();
  const cfg = path.join(h, ".codex/config.toml");
  const original = '# keep me\nmodel = "gpt-x"\n\n[mcp_servers."my.server"]\ncommand = "npx"\nargs = ["pkg"]\n\n[mcp_servers."my.server".env]\nAPI_KEY = "FAKE"\n\n[mcp_servers.remote-one]\nurl = "https://mcp.example.invalid/sse"\n\n[profiles.dev]\nmodel = "y"\n';
  fs.writeFileSync(cfg, original);
  const r = scanFix(h);
  const servers = r.items.filter(i => i.category === "ai-mcp" && i.location === cfg);
  assert.deepEqual(servers.map(s => s.name).sort(), ["my.server", "remote-one"]);
  assert.equal(servers.find(s => s.name === "remote-one").risk, "high");
  const mine = servers.find(s => s.name === "my.server");
  const res = panic(r, { apply: true, only: [mine.id], now: "2026-12-30T03:00:04Z" });
  const after = fs.readFileSync(cfg, "utf8");
  assert.ok(!after.includes("my.server")); assert.ok(after.includes("remote-one"));
  assert.ok(after.includes("# keep me") && after.includes('[profiles.dev]'));
  restore(h, res.manifest.id, [mine.id]);
  const restored = fs.readFileSync(cfg, "utf8");
  assert.ok(restored.includes('[mcp_servers."my.server"]') && restored.includes("remote-one") && restored.includes("# keep me"));
});
