import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createCipheriv,scryptSync} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as kw from '../src/index.mjs';
import * as web from '../src/web.mjs';
import {audit,gate} from '../src/audit.mjs';
const context='hardening/synthetic';
const passphrase='synthetic vault password';
const fixture=(t)=>{const dir=fs.mkdtempSync(path.join(os.tmpdir(),'kw-hardening-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));return dir;};

test('external AES-256-GCM provider known answer (zero key/IV, no AAD)',()=>{
  // NIST GCM proposal test case, also reproduced in BoringSSL cipher tests.
  // Test-only fixed nonce; never an SDK encryption option.
  const c=createCipheriv('aes-256-gcm',Buffer.alloc(32),Buffer.alloc(12),{authTagLength:16});
  assert.equal(Buffer.concat([c.update(Buffer.alloc(16)),c.final()]).toString('hex'),'cea7403d4d606b6e074ec5d3baf39d18');
  assert.equal(c.getAuthTag().toString('hex'),'d0d1c8a799996bf0265b98b5d48ab919');
});
test('external RFC 7914 section 12 scrypt provider known answer',()=>{
  // Small RFC test parameters only; not the production-facing SDK profile.
  const expected='77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906';
  assert.equal(scryptSync('','',64,{N:16,r:1,p:1}).toString('hex'),expected);
});
test('Node and Web reject ill-formed Unicode, preserve caller buffers and valid Unicode',async()=>{
  const key=kw.generateKey(),wk=await web.importKey(kw.exportKey(key));
  assert.throws(()=>kw.seal('\ud800',{key,context}),/Unicode/);
  assert.throws(()=>kw.hash('\udfff'),/Unicode/);
  await assert.rejects(web.seal('\ud800',{key:wk,context}));
  const data=Buffer.from('İ 🔐');const before=Buffer.from(data);
  const env=kw.seal(data,{key,context});assert.deepEqual(data,before);
  assert.deepEqual(kw.open(env,{key,context}),before);
  assert.deepEqual(Buffer.from(await web.open(env,{key:wk,context})),before);
});
test('vault and password share a KDF slot in both directions and recover after busy',async()=>{
  const v=kw.createVault({tenant:'synthetic'});
  const p=kw.hashPassword('synthetic password');
  await assert.rejects(v.snapshot(passphrase),/busy/);
  const record=await p;
  const s=v.snapshot(passphrase);
  await assert.rejects(kw.verifyPassword('synthetic password',record),/busy/);
  const snapshot=await s;
  assert.ok(await kw.verifyPassword('synthetic password',record));
  assert.equal((await kw.unlockVault(snapshot,{tenant:'synthetic',password:passphrase})).status().version,1);
});
test('seeded mutation regression: 1024 authenticated field mutations rejected by Node and Web',async()=>{
  const key=kw.generateKey(),wk=await web.importKey(kw.exportKey(key));
  const env=kw.seal(Buffer.alloc(128,123),{key,context});
  let state=0x12345678; const next=()=>{state^=state<<13;state^=state>>>17;state^=state<<5;return state>>>0;};
  for(let i=0;i<1024;i++){
    const fields=env.split('.'),field=1+next()%3,b=Buffer.from(fields[field],'base64url');
    b[next()%b.length]^=1<<(next()%8);fields[field]=b.toString('base64url');
    const bad=fields.join('.');assert.throws(()=>kw.open(bad,{key,context}));
    await assert.rejects(web.open(bad,{key:wk,context}));
  }
});
test('separator floods and trailing fields fail closed for symmetric, vault and PQ formats',async()=>{
  const key=kw.generateKey(),v=kw.createVault({tenant:'synthetic'}),wk=await web.importKey(kw.exportKey(key));
  const suffix='.'.repeat(2*1024*1024), env=kw.seal('x',{key,context}),rec=v.encrypt('x',{context});
  assert.throws(()=>kw.open(env+suffix,{key,context}));await assert.rejects(web.open(env+suffix,{key:wk,context}));
  assert.throws(()=>v.decrypt(rec+suffix,{context}));
  await assert.rejects(kw.unlockVault('kwv1'+suffix,{tenant:'synthetic',password:passphrase}));
  if(kw.pqStatus().available){const k=kw.generatePQKeys(),q=kw.pqSeal('x',{publicKey:k.publicKey,context});assert.throws(()=>kw.pqOpen(q+suffix,{privateKey:k.privateKey,context}));}
});
test('audit marks linked source as incomplete and never reports its contents',t=>{
  const root=fixture(t),outside=fixture(t);const source=path.join(outside,'outside.js');fs.writeFileSync(source,'const encryptionKey = "synthetic-placeholder";');fs.linkSync(source,path.join(root,'linked.js'));
  const r=audit(root);assert.equal(r.stats.files,0);assert.equal(r.stats.truncated,true);assert.equal(r.findings.length,0);assert.equal(gate(r,'none'),false);
});
test('audit exact finding cap remains incomplete even on final file',t=>{
  const root=fixture(t);fs.writeFileSync(path.join(root,'many.js'), 'Math.random();\n'.repeat(2000));
  const r=audit(root);assert.equal(r.findings.length,2000);assert.equal(r.stats.truncated,true);assert.equal(gate(r,'none'),false);
});
