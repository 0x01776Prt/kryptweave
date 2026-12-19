import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {audit, gate} from './audit.mjs';
import {pqStatus} from './pq.mjs';

export const POLICY_FILE = 'kryptweave.policy.json';
export const profiles = Object.freeze(['standard','strict','pq']);
export function project(dir) {
  const r=fs.realpathSync(dir);
  if(!fs.statSync(r).isDirectory()||r===path.parse(r).root||r===fs.realpathSync(os.homedir())) throw Error('Select a specific project directory, not the filesystem root or home.');
  return r;
}
function config(profile) {
  if(!profiles.includes(profile))throw Error('Unknown policy profile.');
  return {schema:'kw-policy-v1',failOn:profile==='strict'?'medium':'high',requireNativePQ:profile==='pq'};
}
function validate(value) {
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).sort().join(',')!=='failOn,requireNativePQ,schema'||value.schema!=='kw-policy-v1'||!['high','medium','info'].includes(value.failOn)||typeof value.requireNativePQ!=='boolean')throw Error('Invalid policy: expected kw-policy-v1, failOn high|medium|info, and boolean requireNativePQ.');
  return {schema:value.schema,failOn:value.failOn,requireNativePQ:value.requireNativePQ};
}
export function readPolicy(dir) {
  const root=project(dir),file=path.join(root,POLICY_FILE);
  let fd;
  try {
    const stat=fs.lstatSync(file);
    if(!stat.isFile()||stat.nlink!==1||stat.size>4096)throw Error('Policy must be a regular single-link file, at most 4096 bytes.');
    fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));
    const st=fs.fstatSync(fd);
    if(!st.isFile()||st.nlink!==1||st.size>4096||stat.ino!==st.ino||stat.dev!==st.dev)throw Error('Policy changed or is unsupported.');
    const buf=Buffer.alloc(st.size+1),n=fs.readSync(fd,buf,0,buf.length,0);
    if(n!==st.size)throw Error('Policy changed during read.');
    let value;try{value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(buf.subarray(0,n)));}catch{throw Error('Policy must contain valid UTF-8 JSON.');}
    return validate(value);
  }catch(e){if(e.code==='ENOENT')throw Error('No project policy. Run kryptweave init first.');throw e;}finally{if(fd!==undefined)fs.closeSync(fd);}
}
export function initProject(dir,{profile='standard',apply=false}={}) {
  const root=project(dir),policy=config(profile),file=path.join(root,POLICY_FILE);
  let exists=false;
  try{fs.lstatSync(file);exists=true;}catch(e){if(e.code!=='ENOENT')throw e;}
  if(apply){if(exists)throw Error('Policy already exists; refusing to overwrite.');fs.writeFileSync(file,JSON.stringify(policy,null,2)+'\n',{flag:'wx',mode:0o600});}
  return {schema:'kw-init-v1',project:root,mode:apply?'created':'preview',file:POLICY_FILE,exists,policy,note:'Only the policy file is created after explicit approval. No application code, packages, keys or data are changed.'};
}
export function protect(dir) {
  const root=project(dir),policy=readPolicy(root),report=audit(root),runtime=pqStatus();
  const checks={scanGate:gate(report,policy.failOn),coverageGate:report.stats.files>0,runtimeGate:!policy.requireNativePQ||runtime.available};
  return {schema:'kw-protect-v1',policy,checks,gate:checks.scanGate&&checks.coverageGate&&checks.runtimeGate,report,runtime,note:'Heuristic policy gate only; native PQ readiness refers to this CLI runtime, not the target application.'};
}
export function ciConfig(dir) {
  const policy=readPolicy(dir);
  return {schema:'kw-ci-v1',policy,command:'node ./node_modules/kryptweave/bin/kryptweave.mjs protect .',setup:'Install the reviewed local KryptWeave npm tarball as a dev dependency and commit its lockfile. CI must have access to the same tarball. Run npm ci --ignore-scripts before the command.',exitCodes:{0:'policy gate passed',1:'operation/configuration error',2:'policy gate failed'},note:'No workflow file or package manifest is modified. No network or project code execution by this command.'};
}
