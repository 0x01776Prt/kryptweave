import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {audit} from './audit.mjs';
import {project, protect} from './project.mjs';
import {rules} from './rules.mjs';

const priorities={high:0,medium:1,info:2};
const version='0.22.0';
const maxGitOutput=4*1024*1024;
// Git context is optional and informational. Never restrict the audit to changed files.
function git(root,args){
  const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('GIT_')));
  const r=spawnSync('git',['--no-pager','-c','core.fsmonitor=false','-C',root,...args],{env,encoding:'buffer',maxBuffer:maxGitOutput,timeout:15000,windowsHide:true});
  if(r.error||r.status!==0)throw Error('Git context unavailable. Use a trusted checkout and a locally available commit.');
  try{return new TextDecoder('utf-8',{fatal:true}).decode(r.stdout);}catch{throw Error('Unsupported Git path encoding.');}
}
function committedChanges(root,base){
  if(typeof base!=='string'||!/^([a-f0-9]{40}|[a-f0-9]{64})$/.test(base))throw Error('Base must be a full lowercase Git commit ID.');
  if(git(root,['rev-parse','--show-prefix'])!=='\n')throw Error('Git context requires the repository root.');
  if(git(root,['cat-file','-t',base]).trim()!=='commit')throw Error('Base must identify a commit.');
  const head=git(root,['rev-parse','--verify','HEAD']).trim();
  if(!/^([a-f0-9]{40}|[a-f0-9]{64})$/.test(head))throw Error('Cannot identify HEAD.');
  if(base.length!==head.length)throw Error('Base must use the repository full object ID length.');
  const raw=git(root,['diff','--no-ext-diff','--no-textconv','--no-renames','--name-only','-z',base,head,'--']);
  if(raw&&!raw.endsWith('\0'))throw Error('Incomplete Git path list.');
  const files=new Set(raw.split('\0').filter(Boolean));
  if(files.size>50000)throw Error('Git change list exceeds limit.');
  return {base,head,files};
}
export function sentinel(directory,{base}={}){
  const root=project(directory);
  const context=base===undefined?null:committedChanges(root,base);
  const result=protect(root);
  const findings=result.report.findings.map(f=>({...f, ...(context?{committedChange:context.files.has(f.file)}:{})}));
  findings.sort((a,b)=>priorities[a.severity]-priorities[b.severity]||Number(b.committedChange??false)-Number(a.committedChange??false)||a.file.localeCompare(b.file,'en')||a.line-b.line||a.id.localeCompare(b.id));
  return {schema:'kw-sentinel-v1',gate:result.gate,policy:result.policy,checks:result.checks,stats:result.report.stats,counts:result.report.counts,scopeCounts:result.report.scopeCounts,findings,
    git:context?{base:context.base,head:context.head,changedPaths:context.files.size,findingsOnChangedPaths:findings.filter(f=>f.committedChange).length,scope:'committed-base-to-head; audit reads working tree'}:null,
    note:'Whole-project bounded heuristic scan, including test/example findings. Git hints never suppress findings or change the gate. Not a security certification.'};
}
const inventoryProfiles=[
 ['KW006','RSA family','public-key','pq-migration-review','Identify signature or key-establishment usage, protocol dependencies and retention requirements.'],
 ['KW007','Classical elliptic-curve family','public-key','pq-migration-review','Review actual algorithm, protocol, interoperability and exposure to future quantum attacks.'],
 ['KW008','SHA-256','digest','context-review','Review usage; no blanket migration required. Password hashing is a separate concern.'],
 ['KW011','Post-quantum algorithm or hybrid reference','post-quantum','implementation-review','Confirm actual provider, parameter set, protocol and interoperability. A reference does not establish deployment.'],
 ['KW005','Legacy digest family','digest','legacy-review','Review security-sensitive uses before choosing a replacement.'],
 ['KW003','Legacy or unsafe cipher family','symmetric','legacy-review','Review mode and existing ciphertext migration; do not replace blindly.'],
 ['KW012','AES-GCM family','symmetric','context-review','Review nonce uniqueness, key management and authentication checks.'],
 ['KW013','SHA-3 family','digest','context-review','Review purpose and parameters; digest choice alone does not establish security.'],
 ['KW014','Password KDF family','password-kdf','implementation-review','Review salt, cost parameters, rate limiting and migration.']
];
export function cryptoInventory(directory){
  const report=audit(project(directory));
  const groups=inventoryProfiles.map(([id,family,category,review,guidance])=>{
    const locations=report.findings.filter(f=>f.id===id).map(({file,line,column,analysis,algorithms})=>({file,line,...(column?{column}:{}),analysis,...(algorithms?{algorithms:[...algorithms]}:{})}));
    return {ruleId:id,family,category,review,guidance,matches:locations.length,locations};
  }).filter(g=>g.matches);
  return {schema:'kw-crypto-inventory-v1',completeWithinScanLimits:!report.stats.truncated&&report.stats.files>0,stats:report.stats,groups,note:'Heuristic source references, not deployed assets, distinct algorithm instances or a CycloneDX CBOM. Excluded paths and dynamic calls may be missed.'};
}
// Encode each segment; do not allow absolute paths or path traversal in SARIF.
function relativeUri(file){
  const parts=file.split('/');
  if(!parts.length||parts.some(p=>!p||p==='.'||p==='..'||p.includes('\\')))throw Error('Unsupported SARIF path.');
  return parts.map(p=>encodeURIComponent(p).replace(/[!'()*]/g,c=>'%'+c.charCodeAt(0).toString(16).toUpperCase())).join('/');
}
export function toSarif(result){
  const levels={high:'error',medium:'warning',info:'note'};
  return {$schema:'https://json.schemastore.org/sarif-2.1.0.json',version:'2.1.0',runs:[{
    tool:{driver:{name:'KryptWeave Sentinel',version,informationUri:'https://github.com/0x01776Prt/kryptweave',rules:rules.map(r=>({id:r.id,shortDescription:{text:r.title},fullDescription:{text:r.guidance},defaultConfiguration:{level:levels[r.severity]}}))}},
    invocations:[{executionSuccessful:!result.stats.truncated&&result.stats.files>0,toolExecutionNotifications:result.stats.truncated||!result.stats.files?[{level:'warning',message:{text:'Scan incomplete or empty; do not infer absence of findings.'}}]:[]}],
    properties:{policyGate:result.gate,heuristic:true,scanIncomplete:result.stats.truncated,filesScanned:result.stats.files},
    results:result.findings.map(f=>({ruleId:f.id,level:levels[f.severity],message:{text:`${f.title}. ${f.guidance}`},locations:[{physicalLocation:{artifactLocation:{uri:relativeUri(f.file)},region:{startLine:f.line,...(f.column?{startColumn:f.column}:{})}}}],properties:{confidence:'heuristic',analysis:f.analysis,scope:f.scope,...(f.committedChange===undefined?{}:{committedChange:f.committedChange})}}))
  }]};
}
export function writeSentinelReport(file,data){
  if(typeof file!=='string'||!file||file.includes('\0'))throw Error('New report filename required.');
  fs.writeFileSync(file,JSON.stringify(data,null,2)+'\n',{flag:'wx',mode:0o600});
}
export function formatSentinel(r){
  const rows=[`KRYPTWEAVE SENTINEL | ${r.gate?'PASS':'REVIEW REQUIRED'}`,`Files ${r.stats.files} | High ${r.counts.high} | Medium ${r.counts.medium} | Info ${r.counts.info}`,`Scan ${r.checks.scanGate?'PASS':'FAIL'} | Coverage ${r.checks.coverageGate?'PASS':'FAIL'} | Runtime ${r.checks.runtimeGate?'PASS':'FAIL'}`];
  if(r.git)rows.push(`Committed changes: ${r.git.changedPaths} paths | Findings on changed paths: ${r.git.findingsOnChangedPaths} (priority hint only)`);
  for(const f of r.findings.slice(0,30))rows.push(`[${f.severity.toUpperCase()}] ${f.id} ${JSON.stringify(f.file)}:${f.line}${f.committedChange?' [changed path]':''} — ${f.title}`);
  if(r.findings.length>30)rows.push(`${r.findings.length-30} further findings; export JSON or SARIF.`);
  rows.push(r.note);return rows.join('\n');
}
