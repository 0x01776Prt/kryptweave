// Exercise the CLI on a new disposable copy only; never on the actual project.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
const cli=fileURLToPath(new URL('../bin/kryptweave.mjs',import.meta.url));
const fixture=fileURLToPath(new URL('../fixtures/autofix/agent.mjs',import.meta.url));
const root=fs.mkdtempSync(path.join(os.tmpdir(),'kw-autofix-demo-'));
const file='agent.mjs',arg='--file='+file;
function call(expected,...args){const r=spawnSync(process.execPath,[cli,...args],{encoding:'utf8'});assert.equal(r.status,expected,r.stderr);return r.stdout;}
try{
  const original=fs.readFileSync(fixture);fs.writeFileSync(path.join(root,file),original);
  call(2,'verify',root);console.log('[PASS] Initial TLS finding detected');
  const p=JSON.parse(call(0,'fix',root,'--dry-run',arg));assert.equal(p.edits.length,1);assert.deepEqual(fs.readFileSync(path.join(root,file)),original);console.log('[PASS] Preview only: KW010 false -> true');
  call(0,'fix',root,'--apply',arg,'--expect='+p.id);console.log('[PASS] Approved preview applied to disposable copy');
  call(0,'verify',root);console.log('[PASS] Heuristic gate passes after fix');
  call(0,'rollback',root,arg,'--expect='+p.id);assert.deepEqual(fs.readFileSync(path.join(root,file)),original);console.log('[PASS] Rollback restored exact original bytes');
  call(2,'verify',root);console.log('[PASS] Unsafe setting detected again after rollback');
}finally{fs.rmSync(root,{recursive:true,force:true});}
