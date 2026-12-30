import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {scan,panic,restore,verifyQuarantine,sha256} from '../dist/index.js';
import {fixtureCli} from './fixture-cli.mjs';
const tmp=fs.realpathSync(os.tmpdir());
function fixture(t){
 const d=fs.mkdtempSync(path.join(tmp,'aq-operational-'));t.after(()=>fs.rmSync(d,{recursive:true,force:true}));
 const h=path.join(d,'home'),p=path.join(d,'project');fs.mkdirSync(h,{mode:0o700});fs.mkdirSync(p,{mode:0o700});return {d,h,p};
}
function put(f,v){fs.mkdirSync(path.dirname(f),{recursive:true,mode:0o700});fs.writeFileSync(f,v,{mode:0o600});}
function json(f,v){put(f,JSON.stringify(v));}
function sc(x){return scan({home:x.h,project:x.p,platform:'linux',env:{},processes:'',docker:'',crontab:'',cronDirs:[]});}
function config(x){return path.join(x.h,'.claude/settings.json');}
function mcp(r,name='a'){return r.items.find(i=>i.name===name&&i.category==='ai-mcp');}
test('partial manifest is never verified green',t=>{
 const x=fixture(t),a=path.join(x.h,'.ssh/id_ed25519'),b=path.join(x.h,'.aws/credentials');put(a,'fictional');put(b,'[fixture]\n');
 const r=sc(x);fs.unlinkSync(a);
 const m=panic(r,{apply:true,all:true}).manifest;
 assert.equal(m.status,'partial');const v=verifyQuarantine(x.h,m.id);assert.equal(v.ok,false);assert.equal(v.checks.length,2);assert.equal(v.checks.filter(c=>!c.ok).length,1);
});
test('hash mismatch and failed restore cannot yield green verification',t=>{
 const x=fixture(t),a=path.join(x.h,'.ssh/id_ed25519');put(a,'fictional');const m=panic(sc(x),{apply:true,all:true}).manifest;
 put(m.items[0].backup,'different');assert.equal(verifyQuarantine(x.h,m.id).ok,false);assert.throws(()=>restore(x.h,m.id),/hash mismatch/);assert.equal(verifyQuarantine(x.h,m.id).ok,false);assert.equal(fs.existsSync(a),false);
});
test('restored manifest is no longer verified as quarantined',t=>{
 const x=fixture(t),a=path.join(x.h,'.ssh/id_ed25519');put(a,'fictional');const m=panic(sc(x),{apply:true,all:true}).manifest;
 assert.equal(verifyQuarantine(x.h,m.id).ok,true);restore(x.h,m.id);assert.equal(verifyQuarantine(x.h,m.id).ok,false);assert.equal(fs.readFileSync(a,'utf8'),'fictional');
});
test('intermediate symlink scan is visible, does not read or change separate fixture',t=>{
 const x=fixture(t),outside=path.join(x.d,'outside'),f=path.join(outside,'settings.json');json(f,{mcpServers:{a:{command:'node'}}});fs.symlinkSync(outside,path.join(x.h,'.claude'),'dir');
 const r=sc(x);assert.equal(mcp(r),undefined);assert.ok(r.items.some(i=>i.category==='coverage-gap'&&i.action==='detected-only'));assert.throws(()=>panic(r,{apply:true,all:true}),/coverage incomplete|Nothing quarantinable/);assert.equal(JSON.parse(fs.readFileSync(f)).mcpServers.a.command,'node');
});
test('replacing intermediate root after scan refuses mutation',t=>{
 const x=fixture(t),f=config(x);json(f,{mcpServers:{a:{command:'node'}}});const old=sc(x);const outside=path.join(x.d,'outside');fs.renameSync(path.dirname(f),outside);fs.symlinkSync(outside,path.dirname(f),'dir');
 const m=panic(old,{apply:true,only:[mcp(old).id]}).manifest;assert.equal(m.status,'failed');assert.equal(verifyQuarantine(x.h,m.id).ok,false);assert.equal(JSON.parse(fs.readFileSync(path.join(outside,'settings.json'))).mcpServers.a.command,'node');
});
test('stale serialized library report refuses changed MCP content',t=>{
 const x=fixture(t),f=config(x);json(f,{mcpServers:{a:{command:'node',args:['old']}}});const r=JSON.parse(JSON.stringify(sc(x)));json(f,{mcpServers:{a:{command:'node',args:['new']}}});const before=fs.readFileSync(f);
 const m=panic(r,{apply:true,only:[mcp(r).id]}).manifest;assert.equal(m.status,'failed');assert.match(m.items[0].error,/stale/);assert.deepEqual(fs.readFileSync(f),before);assert.equal(verifyQuarantine(x.h,m.id).ok,false);
});
test('same-size, preserved-mtime file edit changes content-bound ID',t=>{
 const x=fixture(t),f=path.join(x.h,'.ssh/id_ed25519');put(f,'OLD1');const time=new Date('2026-12-01T00:00:00Z');fs.utimesSync(f,time,time);
 const a=sc(x).items[0];fs.writeFileSync(f,'NEW1');fs.utimesSync(f,time,time);const b=sc(x).items[0];assert.notEqual(a.id,b.id);assert.throws(()=>panic(sc(x),{apply:true,only:[a.id]}),/stale/);assert.equal(fs.readFileSync(f,'utf8'),'NEW1');
});
test('recursive identity changes when nested bytes change',t=>{
 const x=fixture(t),f=path.join(x.h,'.claude/skills/example/SKILL.md');put(f,'OLD1');const a=sc(x).items.find(i=>i.category==='ai-skill');fs.writeFileSync(f,'NEW1');const b=sc(x).items.find(i=>i.category==='ai-skill');assert.notEqual(a.id,b.id);
});
test('different whitespace paths never alias or move the wrong sibling',t=>{
 const x=fixture(t),a=path.join(x.h,'.claude/skills/actual  target'),b=path.join(x.h,'.claude/skills/actual target');put(path.join(a,'SKILL.md'),'A');put(path.join(b,'SKILL.md'),'B');
 const r=sc(x),is=r.items.filter(i=>i.category==='ai-skill');assert.equal(is.length,2);const it=is.find(i=>i.location===a);assert.ok(it);
 const m=panic(r,{apply:true,only:[it.id]}).manifest;assert.equal(m.status,'complete');assert.equal(fs.existsSync(a),false);assert.equal(fs.readFileSync(path.join(b,'SKILL.md'),'utf8'),'B');restore(x.h,m.id,[it.id]);assert.equal(fs.readFileSync(path.join(a,'SKILL.md'),'utf8'),'A');
});
test('restore refuses later incompatible object ancestor',t=>{
 const x=fixture(t),f=config(x);json(f,{mcpServers:{a:{command:'node'}}});const r=sc(x),it=mcp(r);const m=panic(r,{apply:true,only:[it.id]}).manifest;json(f,{mcpServers:'later',other:2});const before=fs.readFileSync(f);
 assert.throws(()=>restore(x.h,m.id,[it.id]),/ancestor changed type/);assert.deepEqual(fs.readFileSync(f),before);assert.equal(verifyQuarantine(x.h,m.id).ok,false);
});
test('restore refuses symlinked destination ancestor and preserves external fixture',t=>{
 const x=fixture(t),f=config(x);json(f,{mcpServers:{a:{command:'node'}}});const m=panic(sc(x),{apply:true,all:true}).manifest;const outside=path.join(x.d,'outside');fs.renameSync(path.dirname(f),outside);fs.symlinkSync(outside,path.dirname(f),'dir');const before=fs.readFileSync(path.join(outside,'settings.json'));
 assert.throws(()=>restore(x.h,m.id),/Unsafe intermediate/);assert.deepEqual(fs.readFileSync(path.join(outside,'settings.json')),before);
});
test('TOML config final symlink is not proof of successful quarantine',t=>{
 const x=fixture(t),f=path.join(x.h,'.codex/config.toml');put(f,'[mcp_servers.a]\ncommand="node"\n');const m=panic(sc(x),{apply:true,all:true}).manifest;assert.equal(verifyQuarantine(x.h,m.id).ok,true);
 fs.unlinkSync(f);const target=path.join(x.d,'other.toml');put(target,'[mcp_servers.a]\ncommand="node"\n');fs.symlinkSync(target,f);assert.equal(verifyQuarantine(x.h,m.id).ok,false);
});

test('CLI fixture static scope and explicit conflicting live flags safely rejected',t=>{
  const x=fixture(t);const args=["--home",x.h,"--project",x.p];
  const r=fixtureCli(x.d,"scan",...args,"--json");
  assert.equal(r.code,0);const j=JSON.parse(r.out);assert.match(j.report.disclaimer,/Static scope/);assert.equal(j.report.items.length,0);
  const conflict=fixtureCli(x.d,"status","--home",x.h,"--live");assert.equal(conflict.code,2);assert.match(conflict.out,/Choose either/);
});
test('directory manifest hash remains compatible with v1.3 flat relative-path format',t=>{
 const x=fixture(t),dir=path.join(x.h,'.claude/skills/example');
 put(path.join(dir,'a.txt'),'A');put(path.join(dir,'nested','b.txt'),'B');
 const oldEntries=[];const walk=(d,rel)=>{for(const name of fs.readdirSync(d).sort()){const p=path.join(d,name),r=rel?rel+'/'+name:name,st=fs.lstatSync(p),kind=st.isDirectory()?'dir':'file';
  oldEntries.push(JSON.stringify([r,kind,st.mode&0o7777,kind==='dir'?'':sha256(fs.readFileSync(p))]));if(kind==='dir')walk(p,r);
 }};
 walk(dir,'');const expected=sha256(oldEntries.join('\n'));const r=sc(x),it=r.items.find(i=>i.category==='ai-skill');
 const m=panic(r,{apply:true,only:[it.id]}).manifest;assert.equal(m.items[0].originalHash,expected);restore(x.h,m.id);assert.equal(fs.readFileSync(path.join(dir,'nested','b.txt'),'utf8'),'B');
});

test('incomplete coverage blocks blanket apply and mixed manual-only selections',t=>{
 const x=fixture(t),aws=path.join(x.h,'.aws/credentials'),ssh=path.join(x.h,'.ssh/id_ed25519');
 put(aws,'x'.repeat(2*1024*1024+1));put(ssh,'fictional');
 const r=sc(x);assert.ok(r.coverageGaps.length);assert.throws(()=>panic(r,{apply:true,all:true}),/coverage incomplete/);assert.ok(fs.existsSync(ssh));
 const env=path.join(x.h,'.env');put(env,'FAKE_TOKEN=fixture');const rr=sc(x),manual=rr.items.find(i=>i.category==='env-secret'),key=rr.items.find(i=>i.category==='ssh-key');
 assert.throws(()=>panic(rr,{apply:true,only:[manual.id,key.id]}),/detected-only/);assert.ok(fs.existsSync(ssh));
});
test('invalid current JSON or permission ancestor cannot verify green',t=>{
 const x=fixture(t),f=config(x);json(f,{permissions:{allow:['Bash(python:*)']}});const r=sc(x),it=r.items.find(i=>i.category==='ai-permission');const m=panic(r,{apply:true,only:[it.id]}).manifest;assert.equal(verifyQuarantine(x.h,m.id).ok,true);
 json(f,{permissions:'later'});assert.equal(verifyQuarantine(x.h,m.id).ok,false);assert.throws(()=>restore(x.h,m.id,[it.id]),/changed type/);
 json(f,42);assert.equal(verifyQuarantine(x.h,m.id).ok,false);
});
test('ambiguous TOML cannot verify green or overwrite later config',t=>{
 const x=fixture(t),f=path.join(x.h,'.codex/config.toml');put(f,'[mcp_servers.a]\ncommand="node"\n');const m=panic(sc(x),{apply:true,all:true}).manifest;
 put(f,'mcp_servers = { a = { command = "node" } }');const before=fs.readFileSync(f);assert.equal(verifyQuarantine(x.h,m.id).ok,false);assert.throws(()=>restore(x.h,m.id),/ambiguous/);assert.deepEqual(fs.readFileSync(f),before);
});
