import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {veritasDemo,verifyApplication} from '../src/veritas.mjs';
import {contractClaims} from '../src/contract.mjs';
const cli=fileURLToPath(new URL('../bin/kryptweave.mjs',import.meta.url));
const demoUrl=new URL('../src/veritas-demo-app.mjs',import.meta.url).href;
const tmp=()=>fs.mkdtempSync(path.join(os.tmpdir(),'kw-veritas-test-'));
const writeContract=(dir,claims=contractClaims)=>fs.writeFileSync(path.join(dir,'kryptweave.contract.json'),JSON.stringify({schema:'kw-contract-v1',claims}));
const status=(r,id)=>r.checks.find(c=>c.id===id)?.status;
test('file-backed native application verifies nine synthetic claims and emits no raw data',()=>{
  const r=veritasDemo();assert.equal(r.gate,true);assert.equal(r.counts.VERIFIED,9);assert.equal(r.productionVerified,false);assert.equal(r.execution.osSandbox,false);assert.ok(r.execution.workerInvocations>30);assert.doesNotMatch(JSON.stringify(r),/kw-synthetic-|tenant-a|record-1/);
});
test('deliberate historical key loss blocks rotation claim while core controls pass',()=>{
  const r=veritasDemo({defect:'rotation'});assert.equal(r.gate,false);assert.equal(status(r,'key_rotation'),'FAILED');assert.equal(r.counts.ERROR,0);assert.equal(r.counts.VERIFIED,8);
});
test('external reviewed async adapter needs explicit execution approval, rejects path aliases, and tests only declared claims',()=>{
  const dir=tmp();try{
    writeContract(dir,contractClaims.slice(0,4));
    fs.writeFileSync(path.join(dir,'adapter.mjs'),`export {handle} from ${JSON.stringify(demoUrl)};`);
    fs.symlinkSync('adapter.mjs',path.join(dir,'alias.mjs'));
    assert.throws(()=>verifyApplication(dir,{adapter:'adapter.mjs'}),/allow-exec/);
    assert.throws(()=>verifyApplication(dir,{adapter:'alias.mjs',allowExec:true}),/single-link/);
    assert.throws(()=>verifyApplication(dir,{adapter:path.join(dir,'adapter.mjs'),allowExec:true}),/project-relative/);
    const before=fs.readdirSync(dir).sort();const r=verifyApplication(dir,{adapter:'adapter.mjs',allowExec:true});
    assert.equal(r.gate,true);assert.equal(r.checks.length,4);assert.deepEqual(fs.readdirSync(dir).sort(),before);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('worker exceptions block instead of being interpreted as auth rejection',()=>{
  const dir=tmp();try{writeContract(dir,contractClaims.slice(0,4));fs.writeFileSync(path.join(dir,'adapter.mjs'),'export async function handle(){ throw Error("synthetic internal secret"); }');const r=verifyApplication(dir,{adapter:'adapter.mjs',allowExec:true});assert.equal(r.gate,false);assert.equal(status(r,'round_trip'),'ERROR');assert.equal(status(r,'tamper_rejection'),'UNVERIFIED');assert.equal(r.execution.workerFaults.workerError,3);assert.doesNotMatch(JSON.stringify(r),/internal secret/);}finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('CLI rejects missing opt-in and unknown flags before launching adapters',()=>{
  const dir=tmp();try{writeContract(dir);fs.writeFileSync(path.join(dir,'adapter.mjs'),'throw Error("should never load")');for(const args of [['veritas',dir,'--adapter=adapter.mjs'],['veritas',dir,'--adapter=adapter.mjs','--allow-exec','--unexpected'],['veritas-demo','--defect=unknown']]){const r=spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout:10000});assert.equal(r.status,1);assert.equal(r.stdout,'');assert.doesNotMatch(r.stderr,/should never load/);}}finally{fs.rmSync(dir,{recursive:true,force:true});}
});
