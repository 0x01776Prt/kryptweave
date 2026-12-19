import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {scanAst} from '../src/ast.mjs';
import {audit,gate} from '../src/audit.mjs';
import {quantumPlan,cryptoBom} from '../src/quantum.mjs';
const scan=s=>scanAst(s,'sample.ts');
const ids=r=>r.findings.map(f=>f.id).sort();
test('immutable algorithm aliases and TS wrappers retain canonical inventory',()=>{
 const r=scan(`import {createHash as h} from 'node:crypto';\nconst a = ('sha256' as const);\nconst b = a;\nh(b).update(file);\nconst c='aes-256-gcm';\nconst cfg={algorithm:c};`);
 assert.deepEqual(ids(r),['KW008','KW012']);
 assert.deepEqual(r.findings.flatMap(f=>f.algorithms??[]).sort(),['AES-256-GCM','SHA-256']);
});
test('separate hash handle and password alias produce high finding',()=>{
 const r=scan(`import {createHash as h} from 'node:crypto';\nconst a='sha256';\nconst handle=h(a);\nconst input=req.body.password;\nhandle.update(input);`);
 assert.deepEqual(ids(r),['KW002','KW008']);
});
test('constant aliases reveal embedded key, fixed nonce and disabled TLS without exposing values',()=>{
 const r=scan(`const material='SYNTHETIC_PRIVATE_VALUE';\nconst secretKey=material;\nconst zero=Buffer.alloc(12);\nconst nonce=zero;\nconst off=false;\nconst options={rejectUnauthorized:off};`);
 assert.deepEqual(ids(r),['KW001','KW009','KW010']);
 assert.ok(!JSON.stringify(r).includes('SYNTHETIC_PRIVATE_VALUE'));
});
test('mutable, forward, shadowed and nested bindings are not propagated',()=>{
 const r=scan(`let a='sha256';\ncreateHash(a);\ncreateHash(b);\nconst b='sha256';\nconst c='sha256';\nfunction f(c){createHash(c);}\ncreateHash(c);\nconst d='sha256';\nfunction g(){createHash(d);}\nconst e='sha256';\ne='md5';\ncreateHash(e);`);
 assert.deepEqual(ids(r),[]);
});
test('shadowed and type-only renamed imports do not create algorithm findings',()=>{
 const r=scan(`import {createHash as h} from 'node:crypto';\nfunction f(h){h('sha256');}\nimport type {createHash as t} from 'crypto';\nt('sha256');`);
 assert.deepEqual(ids(r),[]);
});
test('unresolved dynamic values and long alias chains do not invent algorithms',()=>{
 const r=scan(`const a=chooseAlgorithm();\ncreateHash(a);\nconst x0='sha256';\n${Array.from({length:15},(_,i)=>`const x${i+1}=x${i};`).join('\n')}\ncreateHash(x15);`);
 assert.deepEqual(ids(r),[]);
 assert.equal(r.incomplete,false);
});
test('audit gate and CBOM consume resolved candidates; ordinary checksums stay info',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'kw-intel-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const file=path.join(root,'app.ts');
 fs.writeFileSync(file,`const a='sha256';\ncreateHash(a).update(file);`);
 assert.equal(gate(audit(root)),true);
 assert.ok(cryptoBom(quantumPlan(root)).components.some(c=>c.name==='SHA-256'));
 fs.writeFileSync(file,`const a='sha256';\nconst h=createHash(a);\nconst input=req.password;\nh.update(input);`);
 assert.equal(gate(audit(root)),false);
});
