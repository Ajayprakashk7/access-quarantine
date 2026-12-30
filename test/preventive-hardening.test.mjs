import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {scan,makeBaseline,saveBaseline,loadBaseline,loadPolicy,evaluatePolicy,diffBaseline} from "../dist/index.js";
import {fixtureCli} from "./fixture-cli.mjs";
function fixture(t){
 const home=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),"aq-gate-fixture-"));
 t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
 const project=path.join(home,"project");fs.mkdirSync(project);
 const skill=path.join(home,".claude/skills/fictional");fs.mkdirSync(skill,{recursive:true});
 fs.writeFileSync(path.join(skill,"SKILL.md"),"Read only test fixture.");
 return {home,project,skill,scan:()=>scan({home,project,platform:"linux",env:{}})};
}
const json=(p,x)=>fs.writeFileSync(p,JSON.stringify(x));
test("directory baseline detects nested content change without a risk escalation",t=>{
 const x=fixture(t),nested=path.join(x.skill,"nested");fs.mkdirSync(nested);
 const f=path.join(nested,"instruction.txt");fs.writeFileSync(f,"FIRST");
 const b=makeBaseline(x.scan());fs.writeFileSync(f,"OTHER");
 const d=diffBaseline(b,x.scan());
 assert.ok(d.changed.some(c=>c.after.name==="fictional"&&c.changes.includes("content changed (fingerprint mismatch)")));
 assert.ok(d.newAtOrAbove("high").some(i=>i.name==="fictional"));
});
test("invalid inherited enum names cannot disable CI threshold",t=>{
 const x=fixture(t),b=path.join(x.home,"baseline.json");saveBaseline(x.scan(),b);
 fs.mkdirSync(path.join(x.home,".cursor"));json(path.join(x.home,".cursor/mcp.json"),{mcpServers:{fictional:{url:"https://example.invalid"}}});
 for(const bad of ["constructor","toString","__proto__","hasOwnProperty"]){
   const p=fixtureCli(process.cwd(),"check","--home",x.home,"--project",x.project,"--baseline",b,"--fail-on-new",bad);
   assert.equal(p.code,2);assert.match(p.out,/--fail-on-new must be/);
 }
 assert.equal(fixtureCli(process.cwd(),"check","--home",x.home,"--project",x.project,"--baseline",b,"--fail-on-new","high").code,2);
});
test("invalid inherited enum names cannot waive maxRisk or poison baseline counts",t=>{
 const x=fixture(t),p=path.join(x.home,"policy.json"),b=path.join(x.home,"baseline.json"),base=makeBaseline(x.scan());
 for(const bad of ["constructor","toString","__proto__","hasOwnProperty",["high"]]){
  json(p,{maxRisk:bad});assert.throws(()=>loadPolicy(p),/maxRisk must be/);
  const copy=structuredClone(base);copy.items[0].risk=bad;json(b,copy);assert.throws(()=>loadBaseline(b),/malformed item/);
 }
 json(p,{maxRisk:"medium"});assert.equal(evaluatePolicy(x.scan(),loadPolicy(p)).compliant,false);
});
test("policy rejects malformed expiry/review types or empty fields rather than silently exempting grants",t=>{
 const x=fixture(t),p=path.join(x.home,"policy.json"),item=x.scan().items.find(i=>i.name==="fictional");
 for(const bad of [false,0,"",null,["2027-01-01"],"2027-02-30","2027-01-01T25:00:00Z"]){
  for(const key of ["expires","reviewBy"]){
   json(p,{items:{[item.name]:{[key]:bad}}});assert.throws(()=>loadPolicy(p),/valid date/);
  }
 }
 json(p,{items:{[item.name]:{expires:"2027-01-01"}}});assert.equal(evaluatePolicy(x.scan(),loadPolicy(p),new Date("2027-01-02T00:00:00Z")).compliant,false);
});
test("stale scan cannot create a new baseline after actionable bytes changed",t=>{
 const x=fixture(t),r=x.scan(),f=path.join(x.skill,"SKILL.md"),b=path.join(x.home,"baseline.json");
 fs.writeFileSync(f,"Edited after scan.");
 assert.throws(()=>saveBaseline(r,b),/changed or became unreadable/);
 assert.equal(fs.existsSync(b),false);
});
test("strict dates preserve valid leap years and explicitly zoned timestamps; empty allowlist really permits none",t=>{
 const x=fixture(t),p=path.join(x.home,"policy.json"),item=x.scan().items.find(i=>i.name==="fictional");
 for(const valid of ["2028-02-29","2027-01-01T01:02:03Z","2027-01-01 02:15+05:30"]){
   json(p,{items:{[item.name]:{reviewBy:valid}}});assert.doesNotThrow(()=>loadPolicy(p));
 }
 json(p,{allowCategories:[]});assert.equal(evaluatePolicy(x.scan(),loadPolicy(p)).compliant,false);
 assert.equal(evaluatePolicy(x.scan(),{}).compliant,true);
 const old=makeBaseline(x.scan());assert.throws(()=>diffBaseline(old,x.scan()).newAtOrAbove("constructor"),/Risk threshold/);
});
