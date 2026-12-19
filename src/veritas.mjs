// Explicit trusted synthetic application adapter runner. A subprocess is NOT an OS sandbox.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {randomBytes,createHash} from 'node:crypto';
import {validateContract,verifyContract,contractClaims,readContract} from './contract.mjs';
import {project} from './project.mjs';
const worker=fileURLToPath(new URL('./veritas-worker.mjs',import.meta.url));
const demo=fileURLToPath(new URL('./veritas-demo-app.mjs',import.meta.url));
const hash=b=>createHash('sha256').update(b).digest('hex');
const marker=()=>`kw-synthetic-${randomBytes(24).toString('hex')}`;
const states=['VERIFIED','FAILED','UNVERIFIED','ERROR'];
const variants=['none','context','plaintext','tenant','rotation','backup','volatile'];
function adapterPath(root,relative){
  if(typeof relative!=='string'||!relative||path.isAbsolute(relative)||!relative.endsWith('.mjs'))throw Error('Specify a reviewed project-relative .mjs adapter.');
  const p=path.resolve(root,relative),real=fs.realpathSync(p),rel=path.relative(root,real),st=fs.lstatSync(p);
  if(!rel||rel.startsWith('..'+path.sep)||rel==='..'||path.isAbsolute(rel)||p!==real||!st.isFile()||st.nlink!==1||st.size>256*1024)throw Error('Adapter must be a regular, single-link .mjs file inside the project.');
  return real;
}
function readRecords(state){
  const dir=path.join(state,'records'),st=fs.lstatSync(dir);
  if(!st.isDirectory()||st.isSymbolicLink())throw Error('invalid records directory');
  const names=fs.readdirSync(dir);if(names.length>64)throw Error('too many record artifacts');
  let total=0;const bytes=[];
  for(const name of names){
    const p=path.join(dir,name),s=fs.lstatSync(p);
    if(!s.isFile()||s.nlink!==1||s.size>256*1024)throw Error('invalid record artifact');
    const fd=fs.openSync(p,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));
    try{const a=fs.fstatSync(fd);if(!a.isFile()||a.nlink!==1||a.ino!==s.ino||a.dev!==s.dev||a.size!==s.size)throw Error('artifact changed');
      total+=a.size;if(total>1024*1024)throw Error('record budget exceeded');
      const b=Buffer.alloc(a.size+1);let n=0;while(n<b.length){const count=fs.readSync(fd,b,n,b.length-n,n);if(!count)break;n+=count;}
      const end=fs.fstatSync(fd);if(n!==a.size||end.size!==a.size||end.mtimeMs!==a.mtimeMs||end.ctimeMs!==a.ctimeMs)throw Error('artifact changed');bytes.push(b.subarray(0,n));
    }finally{fs.closeSync(fd);}
  }
  return bytes;
}
function decode(v){if(typeof v!=='string'||v.length>90000)throw Error('invalid byte result');const b=Buffer.from(v,'base64');if(b.toString('base64')!==v||b.length>65536)throw Error('invalid byte result');return b;}
function version(v){if(!Number.isSafeInteger(v)||v<1)throw Error('invalid version result');return v;}
function text(v){if(v===null)return null;if(typeof v!=='string'||v.length>4096)throw Error('invalid record result');return v;}
function run(contract,file,variant){
  const c=validateContract(contract),entrySha256=hash(fs.readFileSync(file)),root=fs.mkdtempSync(path.join(os.tmpdir(),'kw-veritas-'));
  const started=Date.now();let calls=0;const faults={timeout:0,workerError:0,budget:0};
  try{
    fs.chmodSync(root,0o700);
    const make=name=>{const dir=path.join(root,name);fs.mkdirSync(dir,{mode:0o700});return dir;};
    const home=make('home');
    function invoke(state,op,args={}){
      const remaining=120000-(Date.now()-started);if(remaining<=0||calls>=100){faults.budget++;throw Error('verification budget exhausted');}calls++;
      const res=spawnSync(process.execPath,[worker,file],{cwd:root,env:{HOME:home,TMPDIR:root,TEMP:root,TMP:root,LANG:'C'},input:JSON.stringify({op,state,args,variant}),encoding:'utf8',timeout:Math.min(5000,remaining),killSignal:'SIGKILL',maxBuffer:256*1024,windowsHide:true});
      if(res.error?.code==='ETIMEDOUT'){faults.timeout++;throw Error('worker timeout');}
      if(res.error||res.status!==0||res.signal||res.stderr){faults.workerError++;throw Error('worker failure');}
      try{const obj=JSON.parse(res.stdout);if(!obj||Object.keys(obj).join(',')!=='value')throw Error('protocol');return obj.value;}catch{faults.workerError++;throw Error('invalid worker response');}
    }
    const coreState=make('core');
    const core=verifyContract(c,{
      seal:(p,{key,context})=>decode(invoke(coreState,'seal',{bytes:p.toString('base64'),key:key.toString('base64'),context})),
      open:(e,{key,context})=>{const v=invoke(coreState,'open',{bytes:e.toString('base64'),key:key.toString('base64'),context});return v===null?null:decode(v);}
    });
    const checks=core.checks.slice(0,4);
    for(const id of c.claims.slice(4)){
      const state=make(id),a=marker(),b=marker(),tenant='tenant-a',other='tenant-b',record='record-1';
      const put=(s,t,r,v)=>version(invoke(s,'put',{tenant:t,record:r,value:v}));
      const get=(s,t,r)=>text(invoke(s,'get',{tenant:t,record:r}));
      let executed=0,passed=0,status='VERIFIED',reason='synthetic_cases_passed';
      const test=fn=>{executed++;try{if(fn()===true)passed++;else if(status!=='ERROR'){status='FAILED';reason='observed_contract_violation';}}catch{status='ERROR';reason='adapter_or_control_error';}};
      const positive=()=>{put(state,tenant,record,a);return get(state,tenant,record)===a;};
      if(id==='plaintext_persistence')test(()=>{
        if(!positive())return false;
        const artifacts=readRecords(state),canary=Buffer.from(a);
        return artifacts.some(v=>v.length>0)&&artifacts.every(v=>!v.includes(canary)&&!v.includes(Buffer.from(canary.toString('base64')))&&!v.includes(Buffer.from(canary.toString('hex'))));
      });
      if(id==='tenant_authorization')test(()=>{
        if(!positive())return false;
        // Both identities are synthetic trusted principals; not an authentication test.
        if(get(state,other,record)!==null||get(state,tenant,record)!==a)return false;
        put(state,other,record,b);
        return get(state,tenant,record)===a&&get(state,other,record)===b&&get(state,'tenant-c',record)===null;
      });
      if(id==='restart_recovery')test(()=>positive()&&get(state,tenant,record)===a);
      if(id==='key_rotation')test(()=>{
        const before=put(state,tenant,record,a);if(get(state,tenant,record)!==a)return false;
        const after=version(invoke(state,'rotate'));if(after<=before)return false;
        return put(state,tenant,'record-2',b)===after&&get(state,tenant,record)===a&&get(state,tenant,'record-2')===b;
      });
      if(id==='backup_recovery')test(()=>{
        if(!positive())return false;
        const backup=make('backup-artifacts');if(invoke(state,'backup',{destination:backup})!==true)throw Error('backup failed');
        if(fs.readdirSync(backup).length===0)return false;
        fs.rmSync(state,{recursive:true,force:true}); // Only our synthetic state; never the project.
        const restored=make('restored-state');if(invoke(restored,'restore',{source:backup})!==true)throw Error('restore failed');
        return get(restored,tenant,record)===a;
      });
      checks.push({id,status,reason,executed,passed});
    }
    const counts=Object.fromEntries(states.map(s=>[s,checks.filter(x=>x.status===s).length]));
    const changed=hash(fs.readFileSync(file))!==entrySha256;
    return {schema:'kw-veritas-report-v1',scope:'explicit_trusted_synthetic_application_adapter',contractSha256:core.contractSha256,adapterEntrySha256:entrySha256,adapterEntryChanged:changed,checks,counts,gate:!changed&&checks.every(x=>x.status==='VERIFIED'),productionVerified:false,runtime:core.runtime,execution:{freshWorkerPerOperation:true,workerInvocations:calls,workerFaults:faults,elapsedMs:Date.now()-started,osSandbox:false},limitations:['synthetic_test_data_only','trusted_adapter_not_independent','declared_flat_records_directory_only','tenant_principals_not_authentication','version_observation_not_key_material_attestation','no_application_wide_or_production_claim','entry_digest_does_not_cover_imports_or_environment','unsigned_report']};
  }finally{fs.rmSync(root,{recursive:true,force:true});}
}
export function veritasDemo({defect='none'}={}){
  if(!variants.includes(defect))throw Error('Unknown demo defect.');
  return {...run({schema:'kw-contract-v1',claims:contractClaims},demo,defect),demo:defect};
}
export function verifyApplication(directory,{adapter,allowExec=false,variant='none'}={}){
  if(allowExec!==true)throw Error('Execution requires --allow-exec for a reviewed synthetic adapter.');
  if(!variants.includes(variant))throw Error('Unknown synthetic variant.');
  const root=project(directory),contract=readContract(root),file=adapterPath(root,adapter);
  return run(contract,file,variant);
}
