import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {audit,gate} from '../src/audit.mjs';
import {scanAst} from '../src/ast.mjs';
const ids=r=>r.findings.map(f=>f.id).sort();
function project(t,files){const root=fs.mkdtempSync(path.join(os.tmpdir(),'kw-ast-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));for(const [file,content] of Object.entries(files)) fs.writeFileSync(path.join(root,file),content);return root;}
test('comments and prose strings do not trigger AST rules',()=>{
  const r=scanAst(`// Math.random(); const secretKey = 'synthetic_not_a_key';\n/* createHash('md5') */\nconst help = "RSA, SHA-256, Math.random(), rejectUnauthorized: false";`, 'x.ts');
  assert.deepEqual(ids(r),[]);assert.equal(r.incomplete,false);
});
test('multiline crypto calls, import alias and TypeScript syntax',()=>{
  const r=scanAst(`import {createHash as h} from 'node:crypto';\nconst password: string = input;\nconst digest = h(\n 'sha256'\n).update(\n password\n);\nconst opts = {rejectUnauthorized:\n false};\nconst nonce = Buffer.alloc(\n 12\n);`, 'x.ts');
  assert.deepEqual(ids(r),['KW002','KW008','KW009','KW010']);assert.ok(r.findings.every(f=>f.column>0 && f.analysis==='ast'));
});
test('CommonJS alias, explicit algorithm inventory and no broad SHA-256 warning',()=>{
  const r=scanAst(`const {createHash: digest} = require('crypto');\nconst checksum = digest('sha256').update(file);\nconst cfg = {algorithm:'ML-KEM-768'};`, 'x.cjs');
  assert.deepEqual(ids(r),['KW008','KW011']);assert.ok(r.findings.every(f=>f.severity==='info'));
});
test('JSX and TSX parse without treating text as code',()=>{
  const r=scanAst(`const View = () => <div>Math.random() and RSA</div>;\nconst token = Math.random();`, 'x.tsx');
  assert.deepEqual(ids(r),['KW004']);assert.equal(r.incomplete,false);
});
test('malformed source uses marked fallback and fails gate',t=>{
  const root=project(t,{'broken.ts':'const broken = ;\nMath.random();'});const r=audit(root);
  assert.equal(r.stats.parseErrors,1);assert.equal(r.stats.heuristicFiles,1);assert.equal(r.stats.truncated,true);assert.equal(gate(r,'none'),false);assert.equal(r.findings[0].analysis,'line-match');
});
test('mixed language scans and framework profile do not expose manifest values',t=>{
  const root=project(t,{'package.json':JSON.stringify({dependencies:{next:'15',react:'19',express:'4'},secret:'DO_NOT_OUTPUT'}),'main.ts':'const nonce = Buffer.alloc(12);','main.py':'token = random.random()'});
  const r=audit(root);assert.equal(r.stats.astFiles,1);assert.equal(r.stats.heuristicFiles,1);assert.deepEqual(r.project.frameworks,['Next.js','React','Express']);assert.deepEqual(ids(r),['KW004','KW009']);assert.ok(!JSON.stringify(r).includes('DO_NOT_OUTPUT'));
});
test('AST finding limit marks partial scan',()=>{
  const r=scanAst('Math.random();\nMath.random();','x.js',1);assert.equal(r.findings.length,1);assert.equal(r.incomplete,true);
});
test('AST parser does not execute source',t=>{
  const root=project(t,{'danger.js':"throw new Error('NEVER_EXECUTE');\nconst secretKey = 'synthetic_test_key_456';"});const r=audit(root);assert.deepEqual(ids(r),['KW001']);assert.ok(!JSON.stringify(r).includes('synthetic_test_key_456'));
});
