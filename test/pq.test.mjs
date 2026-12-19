import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {generatePQKeys,pqSeal,pqOpen,generatePQSigningKeys,pqSign,pqVerify,pqStatus,generateKey,seal,open} from '../src/index.mjs';
const native = typeof c.encapsulate === 'function' && typeof c.decapsulate === 'function';
const opts = {skip: !native && 'native PQ provider unavailable'};
const ctx='tenant/42/document/7';
const flip = s => {const b=Buffer.from(s,'base64url');b[0]^=1;return b.toString('base64url');};
const cli=fileURLToPath(new URL('../bin/kryptweave.mjs',import.meta.url));
test('PQ runtime probe and CLI fail closed; legacy SDK still works',()=>{
  const st=pqStatus(); assert.equal(st.available,native);
  const r=spawnSync(process.execPath,[cli,'pq-status'],{encoding:'utf8'});assert.equal(r.status,native?0:2,r.stderr);assert.equal(JSON.parse(r.stdout).available,native);
  if(!native){assert.throws(()=>generatePQKeys(),/requires Node/);assert.throws(()=>pqOpen('bad'),/requires Node/);assert.throws(()=>pqVerify('x','bad'),/requires Node/);}
  const key=generateKey();assert.equal(open(seal('old',{key,context:ctx}),{key,context:ctx}).toString(),'old');
});
test('hybrid round trips binary, empty, Unicode and randomized envelopes',opts,()=>{
  const k=generatePQKeys();
  for(const pt of [Buffer.alloc(0),Buffer.from([0,255,42]),Buffer.from('Türkçe 🚀')]){
    const a=pqSeal(pt,{publicKey:k.publicKey,context:ctx}),b=pqSeal(pt,{publicKey:k.publicKey,context:ctx});
    assert.notEqual(a,b); assert.deepEqual(pqOpen(a,{privateKey:k.privateKey,context:ctx}),pt);
    const fields=a.split('.');assert.equal(fields[0],'kwq1');assert.deepEqual(fields.slice(1).map(x=>Buffer.from(x,'base64url').length),[1088,32,12,pt.length,16]);
  }
});
test('both hybrid private keys and exact context required',opts,()=>{
  const a=generatePQKeys(),b=generatePQKeys(); const env=pqSeal('secret',{publicKey:a.publicKey,context:ctx});
  for(const privateKey of [b.privateKey,{mlKem:a.privateKey.mlKem,x25519:b.privateKey.x25519},{mlKem:b.privateKey.mlKem,x25519:a.privateKey.x25519},{mlKem:a.privateKey.mlKem},a.publicKey]) assert.throws(()=>pqOpen(env,{privateKey,context:ctx}),/invalid PQ envelope/);
  assert.throws(()=>pqOpen(env,{privateKey:a.privateKey,context:ctx+'x'}));
  assert.throws(()=>pqSeal('x',{publicKey:a.privateKey,context:ctx}));
});
test('every envelope field tamper and noncanonical encoding rejected',opts,()=>{
  const k=generatePQKeys(),env=pqSeal('secret',{publicKey:k.publicKey,context:ctx}),p=env.split('.');
  for(let i=1;i<p.length;i++){const q=[...p];q[i]=flip(q[i]);assert.throws(()=>pqOpen(q.join('.'),{privateKey:k.privateKey,context:ctx}));}
  for(const bad of [env.replace('kwq1','kwq2'),env+'.',env+'=',p.slice(0,5).join('.'),[p[0],p[1],Buffer.alloc(32).toString('base64url'),...p.slice(3)].join('.')])assert.throws(()=>pqOpen(bad,{privateKey:k.privateKey,context:ctx}));
});
test('native DER key serialization and restoration',opts,()=>{
  const k=generatePQKeys(); const publicKey={},privateKey={};
  for(const name of ['mlKem','x25519']){
    publicKey[name]=c.createPublicKey({key:k.publicKey[name].export({format:'der',type:'spki'}),format:'der',type:'spki'});
    privateKey[name]=c.createPrivateKey({key:k.privateKey[name].export({format:'der',type:'pkcs8'}),format:'der',type:'pkcs8'});
  }
  assert.equal(pqOpen(pqSeal('persist',{publicKey,context:ctx}),{privateKey,context:ctx}).toString(),'persist');
});
test('ML-DSA-65 signature authenticates message and context',opts,()=>{
  const k=generatePQSigningKeys(),other=generatePQSigningKeys(),msg='invoice:42';
  const sig=pqSign(msg,{privateKey:k.privateKey,context:ctx});assert.equal(Buffer.from(sig.slice(5),'base64url').length,3309);
  const verify=(m,s=sig,publicKey=k.publicKey,context=ctx)=>pqVerify(m,s,{publicKey,context});
  assert.equal(verify(msg),true);assert.equal(verify('invoice:43'),false);assert.equal(verify(msg,sig,other.publicKey),false);assert.equal(verify(msg,sig,k.publicKey,ctx+'x'),false);
  for(const bad of ['kwd1.'+flip(sig.slice(5)),sig+'=',sig.replace('kwd1','kwd2'),''])assert.equal(verify(msg,bad),false);
  assert.throws(()=>pqSign(msg,{privateKey:k.publicKey,context:ctx}));
});
test('ML-DSA native verification of documented signature framing',opts,()=>{
  const k=generatePQSigningKeys(); const msg=Buffer.from('hello');const frame=Buffer.concat([Buffer.from('kryptweave/kwd1/ml-dsa-65'),Buffer.from(ctx),msg].flatMap(p=>{const n=Buffer.alloc(4);n.writeUInt32BE(p.length);return [n,p];}));
  const sig=pqSign(msg,{privateKey:k.privateKey,context:ctx});assert.ok(c.verify(null,frame,k.publicKey,Buffer.from(sig.slice(5),'base64url')));
  assert.ok(pqVerify(msg,'kwd1.'+c.sign(null,frame,k.privateKey).toString('base64url'),{publicKey:k.publicKey,context:ctx}));
});
test('legacy and PQ formats never fall back; bounds enforced',opts,()=>{
  const k=generatePQKeys(),key=generateKey(),signing=generatePQSigningKeys();const env=pqSeal('x',{publicKey:k.publicKey,context:ctx});
  assert.throws(()=>open(env,{key,context:ctx}));assert.throws(()=>pqOpen(seal('x',{key,context:ctx}),{privateKey:k.privateKey,context:ctx}));
  for(const context of ['', 'x'.repeat(1025), '\ud800'])assert.throws(()=>pqSeal('x',{publicKey:k.publicKey,context}));
  assert.throws(()=>pqSeal(Buffer.alloc(16*1024*1024+1),{publicKey:k.publicKey,context:ctx}));assert.throws(()=>pqSign(Buffer.alloc(16*1024*1024+1),{privateKey:signing.privateKey,context:ctx}));
  assert.throws(()=>pqSeal('\ud800',{publicKey:k.publicKey,context:ctx}));
});
test('kwq1 wire independently decoded with native primitives',opts,()=>{
  const k=generatePQKeys(),msg=Buffer.from('wire test');
  const env=pqSeal(msg,{publicKey:k.publicKey,context:ctx});
  const [kem,ep,iv,ct,tag]=env.split('.').slice(1).map(x=>Buffer.from(x,'base64url'));
  const epKey=c.createPublicKey({format:'jwk',key:{kty:'OKP',crv:'X25519',x:ep.toString('base64url')}});
  const m=c.decapsulate(k.privateKey.mlKem,kem), x=c.diffieHellman({privateKey:k.privateKey.x25519,publicKey:epKey});
  const raw=Buffer.from(k.publicKey.x25519.export({format:'jwk'}).x,'base64url');
  const combined=c.createHash('sha3-256').update(Buffer.concat([m,x,ep,raw,Buffer.from([92,46,47,47,94,92])])).digest();
  const items=[Buffer.from('kryptweave/kwq1/ml-kem-768+x25519/hkdf-sha384/aes-256-gcm'),k.publicKey.mlKem.export({format:'der',type:'spki'}),raw,kem,ep,Buffer.from(ctx)];
  const aad=Buffer.concat(items.flatMap(p=>{const n=Buffer.alloc(4);n.writeUInt32BE(p.length);return [n,p];}));
  const key=Buffer.from(c.hkdfSync('sha384',combined,Buffer.alloc(0),c.createHash('sha384').update(aad).digest(),32));
  const d=c.createDecipheriv('aes-256-gcm',key,iv);d.setAAD(aad);d.setAuthTag(tag);assert.deepEqual(Buffer.concat([d.update(ct),d.final()]),msg);
  m.fill(0);x.fill(0);combined.fill(0);key.fill(0);
});
