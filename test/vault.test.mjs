import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes, scryptSync, createDecipheriv, createCipheriv} from 'node:crypto';
import {createVault, unlockVault, LocalVault} from '../src/index.mjs';
const password=randomBytes(32).toString('base64url'), tenant='tenant-42', context='customer/42/email';
const opts={context};
test('vault rotation retains old reads; new writes use new key and migration preserves data',()=>{
  const v=createVault({tenant}); const a=v.encrypt('alpha',opts), old=v.status().activeKid;
  const next=v.rotate(); assert.notEqual(next.kid,old); assert.equal(next.version,2);
  assert.equal(v.status().keys[0].status,'decrypt-only'); assert.equal(v.decrypt(a,opts).toString(),'alpha');
  const b=v.reencrypt(a,opts); assert.equal(b.split('.')[2],next.kid); assert.equal(v.decrypt(b,opts).toString(),'alpha');
  assert.equal(v.encrypt('',opts).split('.')[2],next.kid); assert.deepEqual(v.decrypt(v.encrypt(Buffer.from([0,255]),opts),opts),Buffer.from([0,255]));
  assert.equal(v.status().keys.length,2); assert.equal(JSON.stringify(v),'{}');
});
test('records bind vault, key and context; never accept raw legacy or unknown formats',()=>{
  const v=createVault({tenant}), w=createVault({tenant}), other=createVault({tenant:'other'});
  const a=v.encrypt('alpha',opts); const parts=a.split('.');
  for(const bad of [w,other]) assert.throws(()=>bad.decrypt(a,opts),/invalid vault record/);
  assert.throws(()=>v.decrypt(a,{context:'other'}),/invalid vault record/);
  for(const i of [0,1,2,3,4,5,6]) { const p=[...parts]; p[i]=(p[i][0]==='A'?'B':'A')+p[i].slice(1); assert.throws(()=>v.decrypt(p.join('.'),opts),/invalid vault record/); }
  assert.throws(()=>v.decrypt(parts.slice(3).join('.'),opts));
  assert.throws(()=>v.encrypt('x',{context:'x'.repeat(513)}));
  assert.throws(()=>createVault({tenant:'bad/tenant'})); assert.throws(()=>new LocalVault());
});
test('maximum SDK payload round trip with maximum context',()=>{
  const v=createVault({tenant:'t'.repeat(64)}), data=Buffer.alloc(16*1024*1024,7), o={context:'x'.repeat(512)};
  assert.deepEqual(v.decrypt(v.encrypt(data,o),o),data);
});
test('encrypted snapshots restore all key versions, are randomized, lock rejects operations',async()=>{
  const v=createVault({tenant}); const a=v.encrypt('alpha',opts); v.rotate(); const b=v.encrypt('beta',opts);
  const snapshot=await v.snapshot(password), snapshot2=await v.snapshot(password); assert.notEqual(snapshot,snapshot2);
  const state=v.status(); v.lock(); for(const f of [()=>v.status(),()=>v.encrypt('x',opts),()=>v.decrypt(a,opts),()=>v.rotate(),()=>v.lock()]) assert.throws(f,/locked/);
  await assert.rejects(v.snapshot(password),/locked/);
  const restored=await unlockVault(snapshot,{tenant,password}); assert.deepEqual(restored.status(),state);
  assert.equal(restored.decrypt(a,opts).toString(),'alpha'); assert.equal(restored.decrypt(b,opts).toString(),'beta');
  const changed=await restored.snapshot(password+'-new'); const reopened=await unlockVault(changed,{tenant,password:password+'-new'}); assert.equal(reopened.decrypt(a,opts).toString(),'alpha');
});
test('wrong tenant/password and modified snapshot fields fail closed',async()=>{
  const v=createVault({tenant}), s=await v.snapshot(password), p=s.split('.');
  await assert.rejects(unlockVault(s,{tenant:'other',password}),/invalid vault snapshot/);
  await assert.rejects(unlockVault(s,{tenant,password:password+'-bad'}),/invalid vault snapshot/);
  for(let i=0;i<p.length;i++){const q=[...p];q[i]=(q[i][0]==='A'?'B':'A')+q[i].slice(1);await assert.rejects(unlockVault(q.join('.'),{tenant,password}),/invalid vault snapshot/);}
  await assert.rejects(unlockVault('a'.repeat(16385),{tenant,password}),/invalid vault snapshot/);
  await assert.rejects(v.snapshot('short'),/passphrase/);
});
test('KDF concurrency limit and no rotation/locking while snapshot in flight',async()=>{
  const v=createVault({tenant}), w=createVault({tenant}); const p=v.snapshot(password);
  assert.throws(()=>v.rotate(),/in progress/); assert.throws(()=>v.lock(),/in progress/);
  await assert.rejects(w.snapshot(password),/busy/); await p; assert.equal(v.rotate().version,2);
});
test('independent snapshot decoder and invalid authenticated state rejection',async()=>{
  const v=createVault({tenant}), s=await v.snapshot(password), [,salt,iv,ct,tag]=s.split('.').map((x,i)=>i===0?x:Buffer.from(x,'base64url'));
  const key=scryptSync(password,salt,32,{N:131072,r:8,p:1,maxmem:160*1024*1024});
  const aad=Buffer.from(`kryptweave/kwv1/scrypt-n131072-r8-p1/aes-256-gcm\0${tenant}\0${salt.toString('base64url')}`);
  const d=createDecipheriv('aes-256-gcm',key,iv);d.setAAD(aad);d.setAuthTag(tag);
  const state=JSON.parse(Buffer.concat([d.update(ct),d.final()])); assert.equal(state.vaultId,v.status().vaultId); assert.equal(state.keys[0].version,1);
  state.keys.push({...state.keys[0],version:2}); const iv2=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv2);c.setAAD(aad);
  const ct2=Buffer.concat([c.update(JSON.stringify(state)),c.final()]);
  const invalid=['kwv1',...[salt,iv2,ct2,c.getAuthTag()].map(b=>b.toString('base64url'))].join('.');key.fill(0);
  await assert.rejects(unlockVault(invalid,{tenant,password}),/invalid vault snapshot/);
});
test('version limit fails without deleting old keys',()=>{
  const v=createVault({tenant}); const a=v.encrypt('old',opts); for(let i=1;i<64;i++)v.rotate();
  assert.throws(()=>v.rotate(),/key limit/); assert.equal(v.status().version,64); assert.equal(v.decrypt(a,opts).toString(),'old');
});
