"use strict";
const byId=id=>document.getElementById(id);
document.querySelectorAll('button.copy').forEach(button=>{
  button.hidden=false;
  button.addEventListener('click',async()=>{
    const value=button.closest('.terminal').querySelector('code').textContent;
    try{await navigator.clipboard.writeText(value);button.textContent='Copied';}
    catch{button.textContent='Select the text to copy';}
    setTimeout(()=>{button.textContent='Copy'},2200);
  });
});
async function refresh(){
  let metadata;
  try{const response=await fetch('./metadata.json',{cache:'no-cache'});if(!response.ok)throw Error('snapshot');metadata=await response.json();}
  catch{byId('freshness').textContent='Published snapshot • metadata unavailable';return;}
  const endpoint='https://api.github.com/repos/'+encodeURIComponent(metadata.owner)+'/'+encodeURIComponent(metadata.repo);
  const repoUrl='https://github.com/'+metadata.owner+'/'+metadata.repo;
  const request=async path=>{const response=await fetch(endpoint+path,{headers:{Accept:'application/vnd.github+json'},credentials:'omit',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(7000)});if(!response.ok)throw Error(response.status);return response.json();};
  const results=await Promise.allSettled([request(''),request('/releases/latest'),request('/commits/'+encodeURIComponent(metadata.branch))]);
  let count=0;
  const [repo,release,commit]=results;
  if(repo.status==='fulfilled'&&Number.isSafeInteger(repo.value.stargazers_count)&&Number.isSafeInteger(repo.value.forks_count)){
    byId('activity').textContent=repo.value.stargazers_count+' stars / '+repo.value.forks_count+' forks';count++;
  }
  if(release.status==='fulfilled'&&typeof release.value.tag_name==='string'&&release.value.tag_name.length<=128){
    byId('release').textContent=release.value.tag_name;byId('release').href=repoUrl+'/releases/tag/'+encodeURIComponent(release.value.tag_name);count++;
  }
  if(commit.status==='fulfilled'&&/^[a-f0-9]{40}$/.test(commit.value.sha)&&/^\d{4}-\d{2}-\d{2}T/.test(commit.value.commit?.committer?.date)){
    const sha=commit.value.sha,date=commit.value.commit.committer.date;
    byId('commit').textContent=sha.slice(0,8);byId('commit').href=repoUrl+'/commit/'+sha;byId('source-date').textContent=date.slice(0,10);byId('source-date').dateTime=date;count++;
  }
  byId('freshness').textContent=count===3?'Live GitHub metadata • examples and documentation are pinned to '+metadata.sha.slice(0,8):count===0?'Published snapshot • live metadata unavailable':'Partially refreshed • unavailable fields retain published snapshot';
}
refresh();

const stages={
  scan:{
    label:'/ SCAN EXAMPLE',badge:'CRITICAL EXPOSURE',score:'39',title:'Findings in the fixture',summary:'From the repository’s published fictional report.',chart:true,
    rows:[['MCP shell','Critical','critical'],['SSH key','Critical','critical'],['Agent hook','High','high'],['SSH host','Medium','medium']],
    note:'No secrets, commands, or live device data appear in this demo.',
    map:'Representative access categories; this is not a monitored machine.'
  },
  plan:{
    label:'/ DRY-RUN EXAMPLE',badge:'NO CHANGES APPLIED',score:'04',title:'Representative plan items',summary:'Four selected fixture entries, not a complete quarantine plan.',chart:false,
    rows:[['MCP shell','Strip config key','critical'],['SSH key','Move file','critical'],['Agent hook','Strip config key','high'],['SSH host','Detected only','medium']],
    note:'Apply and restore are qualified on fictional fixtures only; no local action is executed by this website.',
    map:'Highlighted edge is a proposed local action or detected-only item. No grant disconnected.'
  },
  recover:{
    label:'/ MANUAL RECOVERY',badge:'EXTERNAL ACTION REQUIRED',score:'03',title:'Recovery responsibilities',summary:'Illustrative checklist, not proof of recovery.',chart:false,
    rows:[['Provider grants','Rotate / revoke','high'],['Running agents','Stop separately','high'],['Local configuration','Verify / restore','medium']],
    note:'Quarantine reduces local configuration surface. It is not isolation or provider-side revocation.',
    map:'Highlighted category indicates a manual responsibility, not an observed or revoked grant.'
  }
};
const controls=document.querySelector('.stage-nav');
controls.hidden=false;
const motion=window.matchMedia('(prefers-reduced-motion: reduce)');
let stageTimeline;
let activeStage="scan";
let selectedFinding="MCP shell";
const specimenDetails={
 'MCP shell':'The fixture marks this shell-based MCP configuration critical. Proposed local action: strip the key; separately review running server and issuer access.',
 'SSH key':'The fixture identifies an SSH private key as critical. Proposed local action: move the file with restricted permissions; rotate or revoke the key on servers.',
 'Agent hook':'The fixture marks PreToolUse as high risk. Proposed local action: strip its config key; separately consider already-running commands.',
 'SSH host':'The fixture identifies a configured SSH host as medium risk. Detected only: manually review the host and configuration.',
 'Provider grants':'Review the issuer, scope and ownership. Rotate or revoke separately in the provider console; a moved credential is not revocation.',
 'Running agents':'Stop authorized running agents by normal documented means. Opt-in live inventory may list processes; this tool never kills them.',
 'Local configuration':'Verify a fictional manifest and restore selected fixture items only. Hash checks and conflict refusal support the tested recovery workflow.'
};
const specimenEdges={'MCP shell':'agent','SSH key':'ssh','Agent hook':'agent','SSH host':'ssh','Provider grants':'cloud','Running agents':'agent','Local configuration':'local'};
function inspectSpecimen(title){
  if(!specimenDetails[title])return;
  if(activeStage!=='recover')selectedFinding=title;
  byId('specimen-title').textContent='Selected example — '+title;
  byId('specimen-detail').textContent=specimenDetails[title];
  const edge=specimenEdges[title]; const topology=document.querySelector('.topology');
  topology.dataset.selected=edge;
  topology.dataset.phase=activeStage;
  const state=activeStage==='scan'?'risk observed':activeStage==='plan'?(title==='SSH host'?'detected only · manual review':'proposed local change · not applied'):'manual responsibility · pending';
  byId('map-status').textContent=title+' · '+state;
  byId('map-desc').textContent='Illustrative access topology. Highlighted category: '+edge+'. Selected example: '+title+'. '+state+'. This does not indicate a live network or disconnected grant.';
  document.querySelectorAll('#report-rows button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.item===title)));
  if(window.gsap&&!motion.matches)gsap.fromTo('#specimen-detail',{y:3},{y:0,duration:.25,overwrite:true,clearProps:'transform'});
}

function selectStage(key){
  const info=stages[key];if(!info)return;
  activeStage=key;
  if(stageTimeline)stageTimeline.kill();
  controls.querySelectorAll('button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.stage===key)));
  byId('stage-label').textContent=info.label;
  byId('stage-badge').textContent=info.badge;
  byId('score').textContent=info.score;
  byId('score-label').textContent=info.title;
  byId('score-note').textContent=info.summary;
  byId('risk-chart').hidden=!info.chart;
  const rows=info.rows.map(([title,action,risk])=>{
    const row=document.createElement('button');row.type='button';row.className='row inspect-row';row.dataset.item=title;row.setAttribute('aria-pressed','false');row.setAttribute('aria-controls','specimen');row.addEventListener('click',()=>inspectSpecimen(title));
    const left=document.createElement('span'),dot=document.createElement('i');dot.className='dot '+risk;dot.setAttribute('aria-hidden','true');left.append(dot,title);
    const right=document.createElement('span');right.textContent=action;row.append(left,right);return row;
  });
  byId('report-rows').replaceChildren(...rows);
  const recoveryChoice={'MCP shell':'Provider grants','SSH key':'Provider grants','Agent hook':'Running agents','SSH host':'Local configuration'};
  inspectSpecimen(key==='recover'?recoveryChoice[selectedFinding]:selectedFinding);
  byId('report-note').textContent=info.note;
  byId('map-note').textContent=info.map;
  document.querySelector('.topology').dataset.phase=key;
  byId('stage-announcement').textContent=info.title+'. '+info.badge+'. '+info.note;
  byId('local-outcome').textContent=key==='plan'?'3 proposed local actions · 1 detected only':key==='recover'?'Verify / restore separately':'No action performed';
  if(window.gsap&&!motion.matches){
    stageTimeline=gsap.timeline({defaults:{duration:.32,ease:'power2.out'}});
    stageTimeline.fromTo('.score-line',{y:5},{y:0,clearProps:'transform'})
      .fromTo(rows,{y:6},{y:0,stagger:.045,clearProps:'transform'},'<.04')
      .fromTo('.map-core',{opacity:.5},{opacity:1,clearProps:'opacity'},'<');
  }
}
controls.querySelectorAll('button').forEach(button=>button.addEventListener('click',()=>selectStage(button.dataset.stage)));
selectStage('scan');
motion.addEventListener('change',()=>{if(stageTimeline){stageTimeline.progress(1);stageTimeline.kill();stageTimeline=null;}});
