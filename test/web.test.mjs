import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import * as web from '../src/web.mjs';
import * as node from '../src/index.mjs';
const vectors=JSON.parse(fs.readFileSync(new URL('../fixtures/interop/vectors.json',import.meta.url),'utf8'));
const raw=s=>Buffer.from(s,'base64url');
test('shared kws1 vectors open in Node and Web Crypto; SHA3 agrees',async()=>{
  for(const v of vectors.vectors){
    const nk=node.importKey(v.key),wk=await web.importKey(v.key);
    assert.equal(wk.extractable,false);
    assert.deepEqual(node.open(v.envelope,{key:nk,context:v.context}),raw(v.plaintext));
    assert.deepEqual(Buffer.from(await web.open(v.envelope,{key:wk,context:v.context})),raw(v.plaintext));
    assert.equal(node.hash(raw(v.plaintext)),v.sha3);
  }
});
test('Web Crypto and Node cross-write all fixture payloads',async()=>{
  for(const v of vectors.vectors){
    const nk=node.importKey(v.key),wk=await web.importKey(v.key),context=v.context;
    const plain=raw(v.plaintext),a=await web.seal(plain,{key:wk,context}),b=node.seal(plain,{key:nk,context});
    assert.deepEqual(node.open(a,{key:nk,context}),plain);
    assert.deepEqual(Buffer.from(await web.open(b,{key:wk,context})),plain);
    assert.notEqual(await web.seal(plain,{key:wk,context}),a);
  }
});
test('Web Crypto rejects tamper, wrong key/context, unknown and noncanonical envelopes',async()=>{
  const v=vectors.vectors[1],key=await web.importKey(v.key),context=v.context;
  const p=v.envelope.split('.');
  for(let i=1;i<4;i++){
    const copy=p.slice();copy[i]=(copy[i][0]==='A'?'B':'A')+copy[i].slice(1);
    await assert.rejects(web.open(copy.join('.'),{key,context}));
  }
  for(const e of [v.envelope+'=',v.envelope+'.x',v.envelope.replace('kws1','kwq1'),v.envelope.replace(p[1],p[1]+'\n'),v.envelope.replace(p[3],p[3].slice(0,-1)+'B')]) await assert.rejects(web.open(e,{key,context}));
  await assert.rejects(web.open(v.envelope,{key:await web.generateKey(),context}));
  await assert.rejects(web.open(v.envelope,{key,context:'wrong'}));
  for(const c of ['', 'a'.repeat(1025),'\ud800'])await assert.rejects(web.seal('data',{key,context:c}));
  await assert.rejects(web.importKey(v.key+'='));
  await assert.rejects(web.seal('data',{key:await crypto.subtle.generateKey({name:'AES-GCM',length:128},false,['encrypt','decrypt']),context}));
});
test('Web Crypto generated key is nonextractable, max payload and context work',async()=>{
  const key=await web.generateKey(),context='é'.repeat(512),pt=new Uint8Array(16*1024*1024);
  assert.equal(key.extractable,false);await assert.rejects(crypto.subtle.exportKey('raw',key));
  const e=await web.seal(pt,{key,context}); assert.deepEqual(await web.open(e,{key,context}),pt);
  await assert.rejects(web.seal(new Uint8Array(pt.length+1),{key,context}));
});
test('Node verifies shared synthetic kwp1 password vector',async()=>{
  const p=vectors.password;assert.equal(await node.verifyPassword(p.value,p.record),true);
});
