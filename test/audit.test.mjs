import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {audit,plan,gate} from '../src/audit.mjs';
const cli=fileURLToPath(new URL('../bin/kryptweave.mjs',import.meta.url));
const demo=fileURLToPath(new URL('../fixtures/demo/',import.meta.url));
function run(...args){return spawnSync(process.execPath,[cli,...args],{encoding:'utf8'});}
test('demo findings and no secret value in report',()=>{
  const r=audit(demo); assert.equal(r.stats.files,1);assert.deepEqual(r.counts,{high:4,medium:1,info:2});
  assert.ok(!JSON.stringify(r).includes('NOT_A_REAL_KEY_123456')); assert.equal(gate(r),false);assert.equal(gate(r,'none'),true);
});
test('plan is read-only and SHA-256 not high',()=>{
  const before=fs.readFileSync(path.join(demo,'insecure.js')); const p=plan(audit(demo));
  assert.equal(p.mode,'read-only');assert.equal(p.steps.find(s=>s.id==='KW008').severity,'info');assert.deepEqual(fs.readFileSync(path.join(demo,'insecure.js')),before);
});
test('hidden dirs, dependencies, secret filenames, symlinks and oversized files skipped',t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'kw-')); t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  fs.writeFileSync(path.join(root,'normal.js'),'const sum = sha256(data);');
  for(const d of ['.git','node_modules']){fs.mkdirSync(path.join(root,d));fs.writeFileSync(path.join(root,d,'bad.js'),'Math.random()');}
  fs.writeFileSync(path.join(root,'secrets.js'),'Math.random()'); fs.writeFileSync(path.join(root,'big.js'),Buffer.alloc(1024*1024+1));
  if(process.platform!=='win32') fs.symlinkSync(path.join(root,'normal.js'),path.join(root,'link.js'));
  const r=audit(root);assert.equal(r.stats.files,1);assert.equal(r.findings.length,1);assert.equal(r.counts.info,1);assert.equal(r.stats.truncated,true);assert.equal(gate(r),false);
});
test('CLI status codes and JSON',()=>{
  assert.equal(run('--version').stdout.trim(),'0.30.0');
  const r=run('audit',demo,'--json','--fail-on=high');assert.equal(r.status,2);assert.equal(JSON.parse(r.stdout).counts.high,4);
  assert.equal(run('audit',demo).status,0);assert.equal(run('fix',demo).status,1);assert.equal(run('fix',demo,'--dry-run').status,0);assert.equal(run('audit',demo,'--fail-on=bad').status,1);
});
test('MCP initialize, list, audit, reject path override, migration',()=>{
  const messages=[{id:1,method:'initialize',params:{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'test',version:'1'}}},{method:'notifications/initialized'},{id:2,method:'tools/list'},{id:3,method:'tools/call',params:{name:'audit_crypto',arguments:{}}},{id:4,method:'tools/call',params:{name:'audit_crypto',arguments:{directory:'/'}}},{id:5,method:'tools/call',params:{name:'generate_migration',arguments:{}}}].map(m=>JSON.stringify({jsonrpc:'2.0',...m})).join('\n')+'\n';
  const r=spawnSync(process.execPath,[cli,'mcp',demo],{input:messages,encoding:'utf8',timeout:10000});assert.equal(r.status,0,r.stderr);const res=r.stdout.trim().split('\n').map(JSON.parse);
  assert.equal(res.length,5);assert.equal(res[0].result.protocolVersion,'2025-11-25');assert.equal(res[1].result.tools.length,10);assert.equal(JSON.parse(res[2].result.content[0].text).counts.high,4);assert.equal(res[3].error.code,-32602);assert.equal(JSON.parse(res[4].result.content[0].text).mode,'read-only');
});

test('test-path hints do not weaken scan gate',t=>{const root=fs.mkdtempSync(path.join(os.tmpdir(),'kw-scope-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));fs.mkdirSync(path.join(root,'fixtures'));fs.writeFileSync(path.join(root,'fixtures','x.js'),'const tls={rejectUnauthorized:false};');const r=audit(root);assert.equal(r.findings[0].scope,'test');assert.equal(r.scopeCounts.test,1);assert.equal(gate(r,'high'),false);});
