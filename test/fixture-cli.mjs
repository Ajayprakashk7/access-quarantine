import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {execFileSync} from "node:child_process";
export function fixtureCli(cwd,...args){
  const home=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),"aq-cli-home-"));
  try{
    const env={HOME:home,USERPROFILE:home,TMPDIR:home,TEMP:home,TMP:home,PATH:home};
    if(process.platform==="win32"&&process.env.SystemRoot)env.SystemRoot=process.env.SystemRoot;
    return {code:0,out:execFileSync(process.execPath,[path.resolve("dist/cli.js"),...args,"--no-live"],{cwd,env,encoding:"utf8",stdio:["ignore","pipe","pipe"]})};
  }catch(e){return {code:e.status,out:(e.stdout||"")+(e.stderr||"")};}
  finally{fs.rmSync(home,{recursive:true,force:true});}
}
