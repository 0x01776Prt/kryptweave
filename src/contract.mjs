// Declarative contracts and explicitly invoked synthetic adapter tests. No target discovery/import.
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {types} from 'node:util';
import {project} from './project.mjs';

export const CONTRACT_FILE='kryptweave.contract.json';
const schema='kw-contract-v1', maxFile=4096, maxEnvelope=65536;
const core=['round_trip','wrong_key_rejection','wrong_context_rejection','tamper_rejection'];
const deferred=['plaintext_persistence','tenant_authorization','restart_recovery','key_rotation','backup_recovery'];
export const contractClaims=Object.freeze([...core,...deferred]);
const isRecord=v=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&[Object.prototype,null].includes(Object.getPrototypeOf(v));
export function validateContract(value){
  if(!isRecord(value)||Object.keys(value).sort().join(',')!=='claims,schema'||value.schema!==schema||!Array.isArray(value.claims)||value.claims.length<core.length||value.claims.length>contractClaims.length)throw Error('Invalid contract schema.');
  const claims=Array.from(value.claims);
  if(claims.some(c=>typeof c!=='string'||!contractClaims.includes(c))||new Set(claims).size!==claims.length||core.some(c=>!claims.includes(c)))throw Error('Contract must include each core claim exactly once and only supported claim IDs.');
  return Object.freeze({schema,claims:Object.freeze(contractClaims.filter(c=>claims.includes(c)))});
}
export function contractDigest(contract){return createHash('sha256').update(JSON.stringify(validateContract(contract))).digest('hex');}
export function readContract(directory){
  const file=path.join(project(directory),CONTRACT_FILE); let fd;
  try{
    const st=fs.lstatSync(file);
    if(!st.isFile()||st.nlink!==1||st.size>maxFile)throw Error('Contract must be a bounded regular single-link file.');
    fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));
    const actual=fs.fstatSync(fd);
    if(!actual.isFile()||actual.nlink!==1||actual.size>maxFile||st.dev!==actual.dev||st.ino!==actual.ino||st.size!==actual.size)throw Error('Contract changed during open.');
    const b=Buffer.alloc(actual.size+1);let n=0;
    while(n<b.length){const count=fs.readSync(fd,b,n,b.length-n,n);if(!count)break;n+=count;}
    const end=fs.fstatSync(fd),current=fs.lstatSync(file);
    if(n!==actual.size||end.size!==actual.size||end.mtimeMs!==actual.mtimeMs||end.ctimeMs!==actual.ctimeMs||!current.isFile()||current.nlink!==1||current.dev!==actual.dev||current.ino!==actual.ino)throw Error('Contract changed during read.');
    let raw,parsed;
    try{raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b.subarray(0,n));parsed=JSON.parse(raw);}catch{throw Error('Contract must be valid UTF-8 JSON.');}
    const valid=validateContract(parsed);
    // This deliberately restricted JSON grammar has only ASCII fixed tokens and no spaces in strings.
    // Comparing compact input catches duplicate keys, escaped aliases and noncanonical string spellings.
    if(raw.replace(/[ \t\r\n]/g,'')!==JSON.stringify(parsed))throw Error('Contract contains duplicate keys or nonliteral tokens.');
    return valid;
  }finally{if(fd!==undefined)fs.closeSync(fd);}
}
const check=(id,status,reason,executed=0,passed=0)=>({id,status,reason,executed,passed});
function report(contract,checks,scope){
  const counts=Object.fromEntries(['VERIFIED','FAILED','UNVERIFIED','ERROR'].map(s=>[s,checks.filter(c=>c.status===s).length]));
  return {schema:'kw-contract-report-v1',scope,contractSha256:contract?contractDigest(contract):null,checks,counts,gate:!!contract&&checks.length>0&&checks.every(c=>c.status==='VERIFIED'),productionVerified:false,note:'Only the declared synthetic adapter cases can be verified. No security certification, application-wide coverage, tenant authorization or production claim.'};
}
export function contractStatus(directory){
  let c;
  const root=project(directory);
  try{fs.lstatSync(path.join(root,CONTRACT_FILE));}catch(e){if(e.code==='ENOENT')return {...report(null,[],'declaration_only'),state:'missing'};return {...report(null,[],'declaration_only'),state:'invalid'};}
  try{c=readContract(root);}catch{return {...report(null,[],'declaration_only'),state:'invalid'};}
  return {...report(c,c.claims.map(id=>check(id,'UNVERIFIED','no_adapter_test_executed')),'declaration_only'),state:'valid'};
}
export function initContract(directory,{apply=false}={}){
  if(typeof apply!=='boolean')throw Error('Invalid contract init option.');
  const root=project(directory),file=path.join(root,CONTRACT_FILE),contract=validateContract({schema,claims:core});
  let exists=false;try{fs.lstatSync(file);exists=true;}catch(e){if(e.code!=='ENOENT')throw e;}
  if(apply){if(exists)throw Error('Contract already exists; refusing replacement.');fs.writeFileSync(file,JSON.stringify(contract,null,2)+'\n',{flag:'wx',mode:0o600});}
  return {schema:'kw-contract-init-v1',mode:apply?'created':'preview',file:CONTRACT_FILE,exists,contract,contractSha256:contractDigest(contract),gate:false,note:'Declaration only. All claims remain unverified until explicitly tested.'};
}
function data(v,max){if(types.isPromise(v)){v.catch(()=>{});throw Error('asynchronous adapter output');}if(!(v instanceof Uint8Array)||v.byteLength>max)throw Error('invalid adapter bytes');return Buffer.from(v);}
// Adapter callbacks execute in the calling process, NOT a sandbox. The caller must supply reviewed,
// synchronous test-only functions. No adapter is loaded from a contract or selected project by this module.
// open must return null for explicit rejection and throw for operational errors.
export function verifyContract(contract,adapter){
  const c=validateContract(contract);
  if(!adapter||typeof adapter.seal!=='function'||typeof adapter.open!=='function'||types.isAsyncFunction(adapter.seal)||types.isAsyncFunction(adapter.open))throw Error('Explicit synchronous seal/open test adapter required.');
  const key=randomBytes(32),wrong=Buffer.from(key);wrong[0]^=1;
  const ctx='kw-contract/synthetic/'+randomBytes(12).toString('hex');
  const payloads=[Buffer.from('synthetic-'+randomBytes(16).toString('hex')),Buffer.alloc(0),Buffer.from([0,255,1,128,0])];
  const seal=p=>{const out=data(adapter.seal(Buffer.from(p),{key:Buffer.from(key),context:ctx}),maxEnvelope);if(!out.length)throw Error('empty envelope');return out;};
  const open=(e,k=key,context=ctx)=>{const out=adapter.open(Buffer.from(e),{key:Buffer.from(k),context});return out===null?null:data(out,maxEnvelope);};
  const equal=(a,b)=>a!==null&&a.equals(b);
  function run(id,cases){
    let passed=0,executed=0,failed=false,errored=false;
    for(const fn of cases){executed++;try{if(fn()===true)passed++;else failed=true;}catch{errored=true;}}
    return check(id,errored?'ERROR':failed?'FAILED':'VERIFIED',errored?'adapter_or_control_error':failed?'observed_contract_violation':'synthetic_cases_passed',executed,passed);
  }
  const checks=[];let baseline;
  checks.push(run(core[0],payloads.map((p,i)=>()=>{const e=seal(p);if(i===0)baseline=e;return equal(open(e),p);})));
  for(const id of core.slice(1)){
    if(checks[0].status!=='VERIFIED'){checks.push(check(id,'UNVERIFIED','positive_control_failed'));continue;}
    const control=()=>{if(!equal(open(baseline),payloads[0]))throw Error('positive control failed');};
    const reject=(e,k,context)=>()=>{control();const rejected=open(e,k,context)===null;control();return rejected;};
    let cases;
    if(id==='wrong_key_rejection')cases=[reject(baseline,wrong,ctx)];
    else if(id==='wrong_context_rejection')cases=[reject(baseline,key,ctx+'/other')];
    else cases=[...new Set([0,Math.floor(baseline.length/2),baseline.length-1])].map(i=>{const b=Buffer.from(baseline);b[i]^=1;return reject(b,key,ctx);});
    checks.push(run(id,cases));
  }
  for(const id of c.claims.filter(id=>deferred.includes(id)))checks.push(check(id,'UNVERIFIED','application_lifecycle_adapter_not_implemented'));
  return {...report(c,checks,'explicit_synthetic_adapter'),runtime:{node:process.version,openssl:process.versions.openssl,platform:process.platform,arch:process.arch}};
}
