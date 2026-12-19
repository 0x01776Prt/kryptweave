import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {captureEvidence,compareEvidence,inspectEvidence,evidenceStatus} from '../src/evidence.mjs';
import {contractClaims} from '../src/contract.mjs';
const demoUrl=new URL('../src/veritas-demo-app.mjs',import.meta.url).href;
const cli=fileURLToPath(new URL('../bin/kryptweave.mjs',import.meta.url));
function git(root,...args){const r=spawnSync('git',args,{cwd:root,encoding:'utf8'});assert.equal(r.status,0,r.stderr);}
function setup(t){const temp=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'kw-evidence-test-')));t.after(()=>fs.rmSync(temp,{recursive:true,force:true}));const root=path.join(temp,'project');fs.mkdirSync(root);git(root,'init','-q');git(root,'config','user.name','Synthetic test');git(root,'config','user.email','test@example.invalid');git(root,'config','commit.gpgsign','false');const adapter='adapter.mjs';fs.writeFileSync(path.join(root,adapter),`import {handle as run} from ${JSON.stringify(demoUrl)};\nimport {variant} from './application.mjs';\nexport const handle=request=>run({...request,variant});\n`);fs.writeFileSync(path.join(root,'application.mjs'),"export const variant='none';\n");fs.writeFileSync(path.join(root,'kryptweave.contract.json'),JSON.stringify({schema:'kw-contract-v1',claims:contractClaims.slice(0,4)}));git(root,'add','.');git(root,'commit','-qm','baseline');return {root,temp,adapter};}
function run(root,adapter,output){return captureEvidence(root,{adapter,allowExec:true,output});}
test('real native application regression across commits, stale source, checksum and no overwrite',t=>{
  const {root,temp,adapter}=setup(t),base=path.join(temp,'base.json'),next=path.join(temp,'next.json');
  const a=run(root,adapter,base);assert.equal(a.body.gate,true);assert.equal(a.body.checks.length,4);assert.equal(evidenceStatus(root,base).gate,true);assert.equal(inspectEvidence(base).sha256,a.sha256);assert.equal(compareEvidence(base,base).gate,true);
  assert.throws(()=>run(root,adapter,base),/already exists/);
  fs.writeFileSync(path.join(root,'application.mjs'),"export const variant='context';\n");assert.equal(evidenceStatus(root,base).gate,false);
  git(root,'add','.');git(root,'commit','-qm','introduce context regression');const b=run(root,adapter,next);assert.equal(b.body.gate,false);assert.notEqual(a.body.sourceBefore.commit,b.body.sourceBefore.commit);
  const diff=compareEvidence(base,next);assert.equal(diff.comparable,true);assert.equal(diff.sourceChanged,true);assert.deepEqual(diff.regressions,['wrong_context_rejection']);assert.equal(diff.gate,false);
  const r=spawnSync(process.execPath,[cli,'evidence','compare',base,next],{encoding:'utf8'});assert.equal(r.status,2);assert.equal(JSON.parse(r.stdout).gate,false);
  const tampered=JSON.parse(fs.readFileSync(next,'utf8'));tampered.body.gate=true;const bad=path.join(temp,'bad.json');fs.writeFileSync(bad,JSON.stringify(tampered,null,2)+'\n');assert.throws(()=>inspectEvidence(bad),/checksum/);
  assert.equal(evidenceStatus(root,next).gate,false);
});
test('authorization, outside-only output, ignored adapter, symlink and untracked source detection',t=>{
  const {root,temp,adapter}=setup(t);const out=path.join(temp,'receipt.json');
  assert.throws(()=>captureEvidence(root,{adapter,output:out}),/allow-exec/);
  assert.throws(()=>run(root,adapter,path.join(root,'receipt.json')),/outside/);
  git(root,'rm','--cached',adapter);fs.writeFileSync(path.join(root,'.gitignore'),adapter+'\n');assert.throws(()=>run(root,adapter,out),/Snapshot requires/);git(root,'add','-f',adapter);fs.unlinkSync(path.join(root,'.gitignore'));
  fs.symlinkSync('application.mjs',path.join(root,'linked.mjs'));assert.throws(()=>run(root,adapter,out),/Linked/);fs.unlinkSync(path.join(root,'linked.mjs'));
  const a=run(root,adapter,out);assert.equal(a.body.gate,true);fs.writeFileSync(path.join(root,'untracked.mjs'),'// changed\n');assert.equal(evidenceStatus(root,out).sourceAndEngineMatch,false);
});
test('changed adapter makes receipts incomparable even with same claims',t=>{
  const {root,temp,adapter}=setup(t);const base=path.join(temp,'base.json'),next=path.join(temp,'next.json');run(root,adapter,base);fs.appendFileSync(path.join(root,adapter),'// different test harness\n');run(root,adapter,next);const diff=compareEvidence(base,next);assert.equal(diff.comparable,false);assert.ok(diff.mismatches.includes('adapter_content'));assert.equal(diff.gate,false);
});
