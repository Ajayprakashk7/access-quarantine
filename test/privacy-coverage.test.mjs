import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { scan, panic, restore, renderMarkdown, renderHtml, verifyQuarantine, makeBaseline } from "../dist/index.js";

function fixture(t) {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "aq-privacy-"));
  t.after(() => fs.rmSync(base, {recursive:true,force:true}));
  const home = path.join(base,"home");
  fs.mkdirSync(home);
  const put = (rel,text) => {
    const file = path.join(home,rel);
    fs.mkdirSync(path.dirname(file),{recursive:true});
    fs.writeFileSync(file,text);
    return file;
  };
  const run = () => scan({home,project:home,platform:"linux",env:{}});
  return {base,home,put,run};
}
const fakeOne = "ghp_SYNTHETICNOSECRET00000001";
const fakeTwo = "ghp_SYNTHETICNOSECRET00000002";

test("redacted permission names are never operational selectors; exact nested/top-level path", t=>{
  const {home,put,run}=fixture(t);
  const a="Bash(python --token "+fakeOne+")";
  const b="Bash(python --token "+fakeTwo+")";
  const safe="Bash(git status)";
  const config=put(".claude/settings.json",JSON.stringify({permissions:{allow:[a,b,safe]},allow:[a]}));
  const r=run(), perms=r.items.filter(i=>i.category==="ai-permission");
  // Same physical home/project can be reported twice by different agent labels;
  // select the actual path and distinguish exact raw grants by SHA, not display.
  const nested=perms.filter(i=>i.agent==="Claude Code" && i.jsonPath?.join("/") === "permissions/allow");
  assert.equal(nested.length,2);
  assert.equal(nested[0].name,nested[1].name,"redacted display intentionally collides");
  assert.notEqual(nested[0].id,nested[1].id);
  const top=perms.find(i=>i.jsonPath?.join("/") === "allow");
  assert.ok(top);
  assert.equal(new Set(makeBaseline(r).items.map(i=>i.key)).size,r.items.length);
  const q=panic(r,{apply:true,only:[nested[0].id],now:"2026-12-30T03:10:00Z"});
  assert.equal(q.manifest.items[0].status,"quarantined");
  const stripped=JSON.parse(fs.readFileSync(config,"utf8"));
  assert.deepEqual(stripped.permissions.allow,[b,safe]);
  assert.deepEqual(stripped.allow,[a]);
  assert.equal(verifyQuarantine(home,q.manifest.id).ok,true);
  const manifestDir=path.join(home,".access-quarantine/quarantine",q.manifest.id);
  const surface=JSON.stringify(r)+renderMarkdown(r)+renderHtml(r)+JSON.stringify(q.manifest)+fs.readFileSync(path.join(manifestDir,"manifest.json"),"utf8")+fs.readFileSync(path.join(manifestDir,"journal.json"),"utf8");
  for(const marker of [fakeOne,fakeTwo]) assert.ok(!surface.includes(marker),"identifier leaked");
  restore(home,q.manifest.id,[nested[0].id]);
  assert.deepEqual(new Set(JSON.parse(fs.readFileSync(config,"utf8")).permissions.allow),new Set([a,b,safe]));
  const rr=run();
  const tt=rr.items.find(i=>i.jsonPath?.join("/") === "allow");
  const qq=panic(rr,{apply:true,only:[tt.id],now:"2026-12-30T03:10:01Z"});
  const after=JSON.parse(fs.readFileSync(config,"utf8"));
  assert.deepEqual(after.allow,[]);
  assert.equal(after.permissions.allow.length,3);
  restore(home,qq.manifest.id,[tt.id]);
  assert.deepEqual(JSON.parse(fs.readFileSync(config,"utf8")).allow,[a]);
});

test("secret-shaped raw paths, keys, credential names never exported; unsafe identifiers manual-only",t=>{
  const {put,run,home}=fixture(t);
  const bad=put(".ssh/id_"+fakeOne,"fictional");
  const config=put(".cursor/mcp.json",JSON.stringify({mcpServers:{[fakeTwo]:{command:"x",env:{["API_KEY_"+fakeOne]:"fictional"}},safe:{command:"x",env:{["API_KEY_"+fakeTwo]:"fictional"}}}}));
  put(".codex/config.toml","[mcp_servers."+fakeOne+"]\ncommand=\"x\"\n");
  const r=run();
  const text=JSON.stringify(r)+renderMarkdown(r)+renderHtml(r)+JSON.stringify(makeBaseline(r));
  for(const marker of [fakeOne,fakeTwo]) assert.ok(!text.includes(marker),"secret-shaped identifier leaked");
  const hidden=r.items.filter(i=>i.name.includes("[redacted]"));
  assert.ok(hidden.length>=3);
  for(const item of hidden) {
    assert.equal(item.action,"detected-only");
    assert.equal(item.jsonPath,undefined);
    assert.equal(item.jsonKeys,undefined);
  }
  const safe=r.items.find(i=>i.name==="safe"&&i.location===config);
  const res=panic(r,{apply:true,only:[safe.id]});
  assert.equal(res.manifest.items[0].status,"quarantined");
  assert.ok(!JSON.stringify(res.manifest).includes(fakeTwo));
  assert.ok(fs.existsSync(bad));
  restore(home,res.manifest.id);
});

test("Markdown table escapes pipe and raw HTML",t=>{
  const {put,run}=fixture(t);
  put(".cursor/mcp.json",JSON.stringify({mcpServers:{"x|<img src=x> [click](bad)":{command:"x"}}}));
  const r=run(), md=renderMarkdown(r), html=renderHtml(r);
  assert.ok(md.includes("x\\|&lt;img"),md);
  assert.ok(!md.includes("<img src=x>"),md);
  assert.ok(!html.includes("<img src=x>"),html);
});

test("oversized and symlinked locations are not CLEAN",t=>{
  const {put,run,base,home}=fixture(t);
  put(".aws/credentials","x".repeat(2*1024*1024+1));
  const outside=path.join(base,"outside");
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(outside,"id_unread"),"fictional");
  fs.symlinkSync(outside,path.join(home,".ssh"));
  const r=run();
  assert.notEqual(r.verdict,"CLEAN");
  assert.ok(r.coverageGaps.some(g=>g.reason.includes("size limit")&&g.location.endsWith("credentials")));
  assert.ok(r.coverageGaps.some(g=>/symlink/i.test(g.reason)&&g.location.endsWith(".ssh")));
  assert.ok(!r.items.some(i=>i.name.includes("id_unread")));
  assert.ok(renderMarkdown(r).includes("Incomplete inspection coverage"));
  assert.ok(renderHtml(r).includes("Incomplete inspection coverage"));
});

test("overlapping parent and child scopes reported, parent apply refused without mutation",t=>{
  const {put,run}=fixture(t);
  const adc=put(".config/gcloud/application_default_credentials.json","{}");
  put(".config/gcloud/credentials.db","fictional");
  const r=run(), parent=r.items.find(i=>i.agent==="GCP"&&i.action==="quarantine-dir"),
    child=r.items.find(i=>i.location===adc&&i.category==="credential-store");
  assert.ok(parent&&child);
  assert.ok(parent.scopeIncludes.includes(child.id));
  assert.ok(child.coveredBy.includes(parent.id));
  assert.ok(renderMarkdown(r).includes("Overlapping move scopes"));
  assert.ok(renderHtml(r).includes("Overlapping move scopes"));
  const dry=panic(r,{only:[parent.id]});
  assert.ok(dry.manifest.audit.some(x=>x.includes("overlapping move refused")));
  assert.throws(()=>panic(r,{apply:true,only:[parent.id]}),/overlapping move refused/);
  assert.ok(fs.existsSync(adc));
});

test("CI check blocks an incomplete inspection rather than reporting no changes", async t=>{
  const {home,put,run}=fixture(t);
  const baseline=put("baseline.json",JSON.stringify(makeBaseline(run())));
  put(".aws/credentials","x".repeat(2*1024*1024+1));
  const {spawnSync}=await import("node:child_process");
  const cli=spawnSync(process.execPath,[path.resolve("dist/cli.js"),"check","--no-live","--home",home,"--project",home,"--baseline",baseline],{encoding:"utf8",env:{}});
  assert.equal(cli.status,2,cli.stdout+cli.stderr);
  assert.equal(JSON.parse(cli.stdout).decision,"block");
  assert.match(cli.stdout,/coverage incomplete/i);
});
