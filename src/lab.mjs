import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
import {randomBytes} from 'node:crypto';
import * as kw from './index.mjs';
const message='Synthetic invoice #42', context='terminal/demo/42';
export async function lab(kind) {
  if(kind==='symmetric') {
    const key=kw.generateKey(), envelope=kw.seal(message,{key,context});
    const recovered=kw.open(envelope,{key,context}).toString(); assert.equal(recovered,message);
    assert.throws(()=>kw.open(envelope,{key,context:'wrong'}));
    return {profile:'kws1',envelope,recovered,hash:kw.hash(message),checks:['AES-256-GCM round trip','Wrong context rejected','SHA3-256 computed']};
  }
  if(kind==='password') {
    const password=randomBytes(32).toString('base64url'), record=await kw.hashPassword(password);
    assert.equal(await kw.verifyPassword(password,record),true); assert.equal(await kw.verifyPassword(password+'!',record),false);
    return {profile:'kwp1',checks:['scrypt password verification','Wrong password rejected'],note:'Random synthetic password and record not returned.'};
  }
  if(kind==='pq') {
    if(!kw.pqStatus().available) return {available:false,note:'Native PQ unavailable; no fallback.'};
    const k=kw.generatePQKeys(), s=kw.generatePQSigningKeys(), envelope=kw.pqSeal(message,{publicKey:k.publicKey,context}), sig=kw.pqSign(message,{privateKey:s.privateKey,context});
    assert.equal(kw.pqOpen(envelope,{privateKey:k.privateKey,context}).toString(),message);
    assert.throws(()=>kw.pqOpen(envelope,{privateKey:k.privateKey,context:'wrong'}));
    assert.ok(kw.pqVerify(message,sig,{publicKey:s.publicKey,context})); assert.equal(kw.pqVerify(message+'!',sig,{publicKey:s.publicKey,context}),false);
    return {profile:'kwq1 / kwd1',envelopeBytes:Buffer.byteLength(envelope),signatureBytes:Buffer.from(sig.slice(5),'base64url').length,checks:['Hybrid round trip','Wrong context rejected','ML-DSA-65 signature verified','Modified message rejected']};
  }
  if(kind==='vault') {
    const tenant='terminal-demo', password=randomBytes(32).toString('base64url'), v=kw.createVault({tenant}); let restored;
    try {
      const record=v.encrypt(message,{context}), before=v.status(); v.rotate(); const after=v.status();
      assert.notEqual(before.activeKid,after.activeKid); assert.equal(v.decrypt(record,{context}).toString(),message);
      const migrated=v.reencrypt(record,{context}), snapshot=await v.snapshot(password); v.lock();
      restored=await kw.unlockVault(snapshot,{tenant,password}); assert.equal(restored.decrypt(migrated,{context}).toString(),message); assert.equal(restored.decrypt(record,{context}).toString(),message);
      assert.throws(()=>restored.decrypt(record,{context:'wrong'}));
      return {profile:'kwv1 / kwvr1',before,after,checks:['Active key rotated','Old record readable','Migration verified','Encrypted snapshot restored','Wrong context rejected'],note:'In-memory synthetic demonstration; no keys or backups returned.'};
    } finally {try{v.lock();}catch{} if(restored)restored.lock();}
  }
  if(kind==='bench') {
    const data=Buffer.alloc(4096,42), key=kw.generateKey(), env=kw.seal(data,{key,context}), results=[];
    function measure(operation,fn){const iterations=200;for(let i=0;i<10;i++)fn();const start=performance.now();for(let i=0;i<iterations;i++)fn();const ms=performance.now()-start;results.push({operation,iterations,meanMs:+(ms/iterations).toFixed(4),opsPerSecond:Math.round(iterations*1000/ms)});}
    measure('AES-256-GCM seal',()=>kw.seal(data,{key,context}));measure('AES-256-GCM open',()=>kw.open(env,{key,context}));measure('SHA3-256',()=>kw.hash(data));
    const runtime=kw.pqStatus(); if(runtime.available){const k=kw.generatePQKeys(),s=kw.generatePQSigningKeys(),q=kw.pqSeal(data,{publicKey:k.publicKey,context}),sig=kw.pqSign(data,{privateKey:s.privateKey,context});measure('Hybrid seal',()=>kw.pqSeal(data,{publicKey:k.publicKey,context}));measure('Hybrid open',()=>kw.pqOpen(q,{privateKey:k.privateKey,context}));measure('ML-DSA-65 sign',()=>kw.pqSign(data,{privateKey:s.privateKey,context}));measure('ML-DSA-65 verify',()=>assert.ok(kw.pqVerify(data,sig,{publicKey:s.publicKey,context})));}
    return {runtime,platform:process.platform,arch:process.arch,inputBytes:data.length,results};
  }
  throw Error('unknown laboratory operation');
}
