import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKey,importKey,exportKey,seal,open,hash,hashPassword,verifyPassword} from '../src/index.mjs';
const key=generateKey(), context='tenant/1/customer/7/email';
const options={key,context};
test('round trip string and bytes, including empty data',()=>{
  for(const x of ['hello Türkçe',Buffer.from([0,255,128]),'']) assert.deepEqual(open(seal(x,options),options),Buffer.from(x));
});
test('explicit key serialization and strict decoding',()=>{
  const encoded=exportKey(key); assert.equal(exportKey(importKey(encoded)),encoded);
  assert.throws(()=>importKey(encoded+'=')); assert.throws(()=>importKey('abc'));
  assert.deepEqual(open(seal('x',options),{key:importKey(encoded),context}),Buffer.from('x'));
});
test('randomized envelopes',()=>assert.notEqual(seal('x',options),seal('x',options)));
test('wrong key and context rejected',()=>{
  const e=seal('x',options); assert.throws(()=>open(e,{key:generateKey(),context})); assert.throws(()=>open(e,{key,context:'tenant/2'}));
});
test('tampering in every encoded field rejected',()=>{
  const e=seal('hello',options);
  for(const i of [1,2,3]) {const p=e.split('.');const b=Buffer.from(p[i],'base64url');b[0]^=1;p[i]=b.toString('base64url');assert.throws(()=>open(p.join('.'),options));}
});
test('unknown version, malformed encoding, invalid context and oversized data rejected',()=>{
  const e=seal('x',options);
  for(const bad of [e.replace('kws1','kw1'),e+'=',e+'\n',e+'.x','kws1...']) assert.throws(()=>open(bad,options));
  for(const c of ['', 'x'.repeat(1025),'\ud800']) assert.throws(()=>seal('x',{key,context:c}));
  assert.throws(()=>seal(Buffer.alloc(16*1024*1024+1),options));
  assert.throws(()=>seal('x',{key:Buffer.alloc(32),context}));
});
test('SHA3-256 known answer',()=>assert.equal(hash('abc'),'3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532'));
test('scrypt password verification, unique salt and malformed records',async()=>{
  const a=await hashPassword('synthetic password'), b=await hashPassword('synthetic password');
  assert.notEqual(a,b); assert.equal(await verifyPassword('synthetic password',a),true); assert.equal(await verifyPassword('wrong',a),false);
  for(const r of ['kwp2'+a.slice(4),a+'=',a+'.x','kwp1.a.b']) assert.equal(await verifyPassword('synthetic password',r),false);
  await assert.rejects(hashPassword('')); await assert.rejects(hashPassword('x'.repeat(1025)));
});
test('scrypt process concurrency cap',async()=>{
  const first=hashPassword('one'); await assert.rejects(hashPassword('two'),/busy/); await first;
});
