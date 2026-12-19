// Local evidence receipts. Integrity checksum, NOT a signature or attestation.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {contractClaims,contractDigest,readContract,CONTRACT_FILE} from './contract.mjs';
import {verifyApplication} from './veritas.mjs';
import {readPolicy,POLICY_FILE} from './project.mjs';
const version='0.30.0', schema='kw-evidence-v1', scope='explicit_trusted_synthetic_application_adapter';
const sha=b=>createHash('sha256').update(b).digest('hex');
const digest=v=>sha(JSON.stringify(v));
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const commitId=v=>typeof v==='string'&&/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(v);
const inside=(root,p)=>p===root||(!path.relative(root,p).startsWith('..'+path.sep)&&path.relative(root,p)!=='..'&&!path.isAbsolute(path.relative(root,p)));
const states=['VERIFIED','FAILED','UNVERIFIED','ERROR'];
const reasons={VERIFIED:'synthetic_cases_passed',FAILED:'observed_contract_violation',UNVERIFIED:'positive_control_failed',ERROR:'adapter_or_control_error'};
const limits=Object.freeze(['unsigned_local_receipt_not_attestation','trusted_adapter_not_independent','git_index_and_nonignored_worktree_files_only','ignored_dependencies_and_external_environment_not_captured','before_after_snapshots_not_continuous_monitoring','synthetic_cases_only_not_production_assurance','not_an_os_sandbox']);
const requireThat=(condition,message='Invalid evidence receipt.')=>{if(!condition)throw Error(message);};
const keys=(obj,list)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).sort().join(',')===list.slice().sort().join(',');
const integer=(v,max)=>Number.isSafeInteger(v)&&v>=0&&v<=max;
const utf8=b=>new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b);
function regularBytes(p,max){
  const st=fs.lstatSync(p);requireThat(st.isFile()&&st.nlink===1&&st.size<=max,'Expected bounded regular single-link file.');
  const fd=fs.openSync(p,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));
  try{const a=fs.fstatSync(fd);requireThat(a.isFile()&&a.nlink===1&&a.dev===st.dev&&a.ino===st.ino&&a.size===st.size,'File changed.');
    const b=Buffer.alloc(a.size+1);let n=0;while(n<b.length){const k=fs.readSync(fd,b,n,b.length-n,n);if(!k)break;n+=k;}
    const end=fs.fstatSync(fd),now=fs.lstatSync(p);requireThat(n===a.size&&end.size===a.size&&end.mtimeMs===a.mtimeMs&&end.ctimeMs===a.ctimeMs&&now.isFile()&&now.nlink===1&&now.ino===a.ino&&now.dev===a.dev&&now.mtimeMs===a.mtimeMs&&now.ctimeMs===a.ctimeMs,'File changed during snapshot.');return {bytes:b.subarray(0,n),executable:!!(a.mode&0o111)};
  }finally{fs.closeSync(fd);}
}
function git(root,args){
  const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.toUpperCase().startsWith('GIT_')));
  const r=spawnSync('git',['-c','core.fsmonitor=false','-c','core.hooksPath=/dev/null',...args],{cwd:root,env:{...env,GIT_OPTIONAL_LOCKS:'0',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:osNull()},timeout:10000,maxBuffer:4*1024*1024});
  requireThat(!r.error&&r.status===0,'Git snapshot unavailable. Use a dedicated committed test repository.');return utf8(r.stdout);
}
const osNull=()=>process.platform==='win32'?'NUL':'/dev/null';
function rootOf(dir){const root=fs.realpathSync(dir);requireThat(fs.statSync(root).isDirectory()&&fs.realpathSync(git(root,['rev-parse','--show-toplevel']).trimEnd())===root,'Evidence requires the Git repository root.');return root;}
function relativeFile(root,name){
  requireThat(typeof name==='string'&&name.length>0&&!name.includes('\\')&&!path.isAbsolute(name)&&!name.split('/').some(s=>!s||s==='.'||s==='..'||s.toLowerCase()==='.git'),'Invalid project-relative file.');
  const p=path.resolve(root,name);requireThat(inside(root,p)&&p!==root&&fs.realpathSync(p)===p,'Linked or out-of-root source path.');return p;
}
function snapshot(root,adapter,copy){
  const head=git(root,['rev-parse','--verify','HEAD']).trim();requireThat(commitId(head),'Git commit required.');
  requireThat(git(root,['ls-files','--unmerged','-z'])==='','Unmerged index.');
  const names=[...new Set(git(root,['ls-files','--cached','--others','--exclude-standard','-z']).split('\0').filter(Boolean))].sort();
  requireThat(names.length>0&&names.length<=4096&&names.includes(adapter)&&names.includes(CONTRACT_FILE),'Snapshot requires adapter and contract among at most 4096 Git-visible files.');
  const h=createHash('sha256');let bytes=0,adapterSha256;
  for(const name of names){const file=relativeFile(root,name),b=regularBytes(file,8*1024*1024),d=sha(b.bytes);bytes+=b.bytes.length;requireThat(bytes<=64*1024*1024,'Source snapshot byte limit exceeded.');h.update(JSON.stringify([name,b.executable,d])+'\n');if(name===adapter)adapterSha256=d;if(copy)copy(name,b);}
  requireThat(git(root,['rev-parse','--verify','HEAD']).trim()===head,'Git HEAD changed during snapshot.');
  return {commit:head,treeSha256:h.digest('hex'),files:names.length,bytes,adapterSha256};
}
function policySnapshot(root){
  const file=path.join(root,POLICY_FILE);
  try{fs.lstatSync(file);}catch(e){if(e.code==='ENOENT')return {state:'missing',sha256:null};throw e;}
  try{
    const visible=git(root,['ls-files','--cached','--others','--exclude-standard','-z']).split('\0').includes(POLICY_FILE);
    const first=regularBytes(file,4096).bytes;readPolicy(root);const raw=utf8(first);if(raw.replace(/[ \t\r\n]/g,'')!==JSON.stringify(JSON.parse(raw)))throw Error('Nonliteral or duplicate policy tokens.');const second=regularBytes(file,4096).bytes;
    if(!first.equals(second))throw Error('Policy changed.');
    return {state:visible?'valid':'ignored',sha256:sha(first)};
  }catch{return {state:'invalid',sha256:null};}
}
function engineDigest(){const files=['contract.mjs','veritas.mjs','veritas-worker.mjs','evidence.mjs'];return digest(files.map(f=>[f,sha(fs.readFileSync(fileURLToPath(new URL(f,import.meta.url))))]));}
function validateBody(b){
  const fields=['schema','toolVersion','engineSha256','scope','createdAt','adapter','contractSha256','sourceBefore','sourceAfter','checks','runtime','gate','productionVerified','limitations'];
  requireThat(keys(b,b?.toolVersion===version?[...fields,'policy']:fields)&&b.schema===schema&&b.scope===scope&&['0.24.0',version].includes(b.toolVersion)&&hex(b.engineSha256)&&hex(b.contractSha256)&&typeof b.createdAt==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(b.createdAt)&&Number.isFinite(Date.parse(b.createdAt))&&b.productionVerified===false);
  if(b.toolVersion===version)requireThat(keys(b.policy,['state','sha256'])&&['missing','invalid','ignored','valid'].includes(b.policy.state)&&(['valid','ignored'].includes(b.policy.state)?hex(b.policy.sha256):b.policy.sha256===null));
  requireThat(typeof b.adapter==='string'&&b.adapter.length<=1024&&b.adapter.endsWith('.mjs')&&!b.adapter.includes('\\')&&!b.adapter.split('/').some(s=>!s||s==='.'||s==='..'||s.toLowerCase()==='.git')&&!path.isAbsolute(b.adapter));
  for(const s of [b.sourceBefore,b.sourceAfter])requireThat(keys(s,['commit','treeSha256','files','bytes','adapterSha256'])&&commitId(s.commit)&&hex(s.treeSha256)&&hex(s.adapterSha256)&&integer(s.files,4096)&&s.files>0&&integer(s.bytes,64*1024*1024));
  requireThat(keys(b.runtime,['node','openssl','platform','arch'])&&Object.values(b.runtime).every(v=>typeof v==='string'&&/^[\w.+-]{1,80}$/.test(v)));
  requireThat(Array.isArray(b.checks)&&b.checks.length>=4&&b.checks.length<=9);
  const ids=b.checks.map(c=>c?.id);requireThat(JSON.stringify(ids)===JSON.stringify(contractClaims.filter(id=>ids.includes(id)))&&contractClaims.slice(0,4).every(id=>ids.includes(id))&&contractDigest({schema:'kw-contract-v1',claims:ids})===b.contractSha256);
  for(const c of b.checks){requireThat(keys(c,['id','status','reason','executed','passed'])&&states.includes(c.status)&&reasons[c.status]===c.reason&&integer(c.executed,3)&&integer(c.passed,c.executed));requireThat(c.status==='VERIFIED'?c.executed>0&&c.passed===c.executed:c.status==='UNVERIFIED'?c.executed===0&&c.passed===0:c.executed>0&&c.passed<c.executed);}
  requireThat(JSON.stringify(b.limitations)===JSON.stringify(limits)&&typeof b.gate==='boolean'&&(!b.gate||b.checks.every(c=>c.status==='VERIFIED')&&digest(b.sourceBefore)===digest(b.sourceAfter)));
  return b;
}
function wrap(body){validateBody(body);return {body,sha256:digest(body)};}
function readReceipt(file){const raw=utf8(regularBytes(file,128*1024).bytes),value=JSON.parse(raw);requireThat(raw===JSON.stringify(value,null,2)+'\n','Receipt must use its original JSON encoding.');requireThat(keys(value,['body','sha256'])&&hex(value.sha256)&&digest(value.body)===value.sha256,'Evidence checksum mismatch.');validateBody(value.body);return value;}
function outputPath(root,output){requireThat(typeof output==='string'&&output.length>0,'Choose a new receipt outside the test repository.');const p=path.resolve(output),parent=fs.realpathSync(path.dirname(p));requireThat(parent===path.dirname(p)&&!inside(root,p),'Receipt output must be outside the test repository, in an existing nonlinked directory.');try{fs.lstatSync(p);throw Error('Receipt already exists; refusing overwrite.');}catch(e){if(e.code!=='ENOENT')throw e;}return p;}
export function captureEvidence(directory,{adapter,allowExec=false,output}={}){
  requireThat(allowExec===true,'Evidence execution requires explicit --allow-exec for a reviewed synthetic adapter.');
  const root=rootOf(directory),dest=outputPath(root,output);relativeFile(root,adapter);
  const before=snapshot(root,adapter),contract=contractDigest(readContract(root)),engine=engineDigest(),policy=policySnapshot(root);
  const result=verifyApplication(root,{adapter,allowExec:true});
  const after=snapshot(root,adapter);const stable=digest(before)===digest(after)&&digest(policy)===digest(policySnapshot(root))&&engine===engineDigest()&&contract===result.contractSha256&&before.adapterSha256===result.adapterEntrySha256&&!result.adapterEntryChanged;
  const body={schema,toolVersion:version,engineSha256:engine,scope,createdAt:new Date().toISOString(),adapter,contractSha256:result.contractSha256,policy,sourceBefore:before,sourceAfter:after,checks:result.checks,runtime:result.runtime,gate:stable&&result.gate,productionVerified:false,limitations:[...limits]};
  const receipt=wrap(body);fs.writeFileSync(dest,JSON.stringify(receipt,null,2)+'\n',{flag:'wx',mode:0o600});return receipt;
}
export function inspectEvidence(file){return readReceipt(file);}
export function compareEvidence(baseFile,currentFile){
  const base=readReceipt(baseFile),current=readReceipt(currentFile),a=base.body,b=current.body;
  const mismatches=['schema','scope','toolVersion','engineSha256','adapter','contractSha256','runtime'].filter(k=>digest(a[k])!==digest(b[k]));
  if(a.sourceBefore.adapterSha256!==b.sourceBefore.adapterSha256)mismatches.push('adapter_content');
  if(JSON.stringify(a.policy)!==JSON.stringify(b.policy))mismatches.push('policy_identity');
  if(digest(a.sourceBefore)!==digest(a.sourceAfter)||digest(b.sourceBefore)!==digest(b.sourceAfter))mismatches.push('source_changed_during_run');
  const comparable=mismatches.length===0;
  const changes=comparable?a.checks.map((c,i)=>({id:c.id,before:c.status,after:b.checks[i].status,regression:c.status==='VERIFIED'&&b.checks[i].status!=='VERIFIED'})):[];
  return {schema:'kw-evidence-diff-v1',baselineSha256:base.sha256,currentSha256:current.sha256,comparable,mismatches,sourceChanged:a.sourceAfter.treeSha256!==b.sourceAfter.treeSha256||a.sourceAfter.commit!==b.sourceAfter.commit,changes,regressions:changes.filter(c=>c.regression).map(c=>c.id),gate:comparable&&a.gate&&b.gate&&!changes.some(c=>c.regression),productionVerified:false,note:'Unsigned receipts from trusted synthetic adapters; no proof of origin, freshness or comprehensive application security.'};
}
export function evidenceStatus(directory,file){const receipt=readReceipt(file),b=receipt.body,now=snapshot(rootOf(directory),b.adapter);const policyMatch=b.toolVersion===version&&digest(b.policy)===digest(policySnapshot(rootOf(directory)));const matches=digest(now)===digest(b.sourceAfter)&&b.engineSha256===engineDigest(),runtimeMatch=digest(b.runtime)===digest({node:process.version,openssl:process.versions.openssl,platform:process.platform,arch:process.arch});return {schema:'kw-evidence-status-v1',receiptSha256:receipt.sha256,sourceAndEngineMatch:matches,runtimeMatch,policyMatch,gate:matches&&runtimeMatch&&policyMatch&&b.gate,productionVerified:false,note:'Local snapshot comparison only; no tests executed and no authenticity or freshness proof.'};}

// Internal TWIN snapshot helper. Destination is supplied only by the trusted scratch runner.
export function materializeTwinSnapshot(directory,adapter,destination){
  const root=rootOf(directory),dest=fs.realpathSync(destination);
  requireThat(dest===path.resolve(destination)&&!inside(root,dest)&&fs.statSync(dest).isDirectory()&&fs.readdirSync(dest).length===0,'Twin destination must be a new empty scratch directory outside the project.');
  const source=snapshot(root,adapter,(name,b)=>{const target=path.join(dest,name);fs.mkdirSync(path.dirname(target),{recursive:true,mode:0o700});fs.writeFileSync(target,b.bytes,{flag:'wx',mode:b.executable?0o700:0o600});});
  return source;
}
export function currentTwinSource(directory,adapter){return snapshot(rootOf(directory),adapter);}
export function twinTreeDigest(directory){
  const root=fs.realpathSync(directory),names=[];let total=0,entries=0;
  function walk(dir,depth){requireThat(depth<=64,'Twin depth limit.');for(const name of fs.readdirSync(dir)){requireThat(++entries<=8192,'Twin entry limit.');const file=path.join(dir,name),st=fs.lstatSync(file);if(st.isDirectory())walk(file,depth+1);else{requireThat(st.isFile()&&st.nlink===1,'Unexpected twin artifact.');names.push(path.relative(root,file).split(path.sep).join('/'));}}}
  walk(root,0);requireThat(names.length<=4096,'Twin file limit.');const h=createHash('sha256');
  for(const name of names.sort()){const b=regularBytes(relativeFile(root,name),8*1024*1024);total+=b.bytes.length;requireThat(total<=64*1024*1024,'Twin byte limit.');h.update(JSON.stringify([name,b.executable,sha(b.bytes)])+'\n');}
  return h.digest('hex');
}
