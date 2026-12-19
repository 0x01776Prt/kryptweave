// Test-only stdin bridge: public synthetic fixtures, not a secret-processing CLI.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import * as node from '../src/index.mjs';
import * as web from '../src/web.mjs';
const {mode,cases,engine}=JSON.parse(fs.readFileSync(0,'utf8'));
const api=engine==='node'?node:engine==='web'?web:null;
if(!api)throw Error('unknown engine');
const result=[];
for(const v of cases){
  const key=await api.importKey(v.key),context=v.context,p=Buffer.from(v.plaintext,'base64url');
  if(mode==='seal') result.push({...v,envelope:await api.seal(p,{key,context})});
  else if(mode==='open')assert.deepEqual(Buffer.from(await api.open(v.envelope,{key,context})),p);
  else throw Error('unknown mode');
}
console.log(JSON.stringify(mode==='seal'?result:cases.length));
