import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {contractClaims,validateContract,contractDigest,initContract,readContract,contractStatus,verifyContract,CONTRACT_FILE} from '../src/contract.mjs';
import {contractDemo,isDemoAuthRejection} from '../src/contract-demo.mjs';
const core=()=>({schema:'kw-contract-v1',claims:contractClaims.slice(0,4)});
function fixture(t){const d=fs.mkdtempSync(path.join(os.tmpdir(),'kw-contract-'));t.after(()=>fs.rmSync(d,{recursive:true,force:true}));return d;}
const cli=(...args)=>spawnSync(process.execPath,['bin/kryptweave.mjs',...args],{encoding:'utf8',timeout:15000});
test('mandatory unique claims, strict schema and stable canonical digest',()=>{
 const c=core(),reversed={schema:c.schema,claims:[...c.claims].reverse()};assert.equal(contractDigest(c),contractDigest(reversed));assert.ok(Object.isFrozen(validateContract(c).claims));
 for(const invalid of [{...c,exec:'touch nope'},{...c,claims:[...c.claims,'round_trip']},{...c,claims:c.claims.slice(1)},{...c,claims:[...c.claims,'unknown']},null,[],{...c,schema:'kw-contract-v2'}])assert.throws(()=>validateContract(invalid));
});
test('preview is read-only, create exclusive, and declaration never verifies',t=>{
 const d=fixture(t);assert.equal(contractStatus(d).state,'missing');assert.equal(initContract(d).mode,'preview');assert.deepEqual(fs.readdirSync(d),[]);const created=initContract(d,{apply:true});assert.equal(created.gate,false);const f=path.join(d,CONTRACT_FILE),before=fs.readFileSync(f);assert.deepEqual(readContract(d),validateContract(core()));assert.throws(()=>initContract(d,{apply:true}));assert.deepEqual(fs.readFileSync(f),before);const r=contractStatus(d);assert.equal(r.state,'valid');assert.equal(r.gate,false);assert.equal(r.counts.UNVERIFIED,4);assert.equal(r.contractSha256,created.contractSha256);if(process.platform!=='win32')assert.equal(fs.statSync(f).mode&0o777,0o600);
});
test('rejects duplicate JSON keys, escaped spellings, malformed UTF8, oversized and linked contracts',t=>{
 const d=fixture(t),f=path.join(d,CONTRACT_FILE),c=JSON.stringify(core());for(const raw of [c.replace('{','{"schema":"kw-contract-v1",'),c.replace('round_trip','round\\u005ftrip'),Buffer.from([255]),Buffer.alloc(4097),'{bad',JSON.stringify({...core(),command:'DO_NOT_EXECUTE'})]){fs.writeFileSync(f,raw);assert.throws(()=>readContract(d));assert.equal(contractStatus(d).state,'invalid');assert.equal(contractStatus(d).gate,false);}fs.unlinkSync(f);const other=path.join(d,'other.json');fs.writeFileSync(other,c);fs.linkSync(other,f);assert.throws(()=>readContract(d));fs.unlinkSync(f);if(process.platform!=='win32'){fs.symlinkSync(other,f);assert.throws(()=>readContract(d));assert.throws(()=>initContract(d,{apply:true}));}
});
test('demo recognizes legacy and OpenSSL 4.1 auth rejection shapes, not unrelated operational errors',()=>{
 const legacy=new Error('Unsupported state or unable to authenticate data');
 const provider=Object.assign(new Error('error:1C800064:Provider routines::bad decrypt'),{code:'ERR_OSSL_BAD_DECRYPT'});
 assert.equal(isDemoAuthRejection(legacy),true);assert.equal(isDemoAuthRejection(provider),true);
 for(const error of [new Error('provider unavailable'),Object.assign(new Error('Unsupported state or unable to authenticate data'),{code:'ERR_CRYPTO_INVALID_STATE'}),Object.assign(new Error('cipher operation failed'),{code:'ERR_OSSL_CIPHER_OPERATION_FAILED'}),Object.assign(new Error('bad decrypt'),{code:'OTHER'}),null,'bad decrypt'])assert.equal(isDemoAuthRejection(error),false);
});
test('native Node Crypto passes synthetic cases with no KryptWeave crypto SDK; context defect fails',()=>{
 const good=contractDemo(),bad=contractDemo(undefined,{omitContext:true});assert.equal(good.gate,true);assert.equal(good.counts.VERIFIED,4);assert.equal(good.productionVerified,false);assert.equal(good.checks.reduce((n,c)=>n+c.executed,0),8);assert.equal(bad.gate,false);assert.equal(bad.counts.FAILED,1);assert.equal(bad.checks.find(c=>c.id==='wrong_context_rejection').status,'FAILED');assert.equal(bad.counts.VERIFIED,3);assert.equal(good.counts.ERROR,0);assert.equal(bad.counts.ERROR,0);assert.equal(bad.checks.find(c=>c.id==='wrong_key_rejection').status,'VERIFIED');assert.equal(bad.checks.find(c=>c.id==='tamper_rejection').status,'VERIFIED');
});
test('declared lifecycle requirements stay unverified, not inferred from encryption',()=>{
 const r=contractDemo({schema:'kw-contract-v1',claims:[...contractClaims]});assert.equal(r.gate,false);assert.equal(r.counts.VERIFIED,4);assert.equal(r.counts.UNVERIFIED,5);assert.ok(r.checks.slice(4).every(c=>c.executed===0));
});
test('broken or reject-all adapters fail positive control; errors and invalid outputs never verify',()=>{
 const rejectAll=verifyContract(core(),{seal:()=>Buffer.from([1]),open:()=>null});assert.equal(rejectAll.checks[0].status,'FAILED');assert.equal(rejectAll.counts.UNVERIFIED,3);const broken=verifyContract(core(),{seal:()=>{throw Error('SECRET_NOT_IN_REPORT');},open:()=>null});assert.equal(broken.counts.ERROR,1);assert.ok(!JSON.stringify(broken).includes('SECRET_NOT_IN_REPORT'));assert.equal(broken.gate,false);const wrong=verifyContract(core(),{seal:()=>Buffer.alloc(65537),open:()=>null});assert.equal(wrong.counts.ERROR,1);const malformed=verifyContract(core(),{seal:()=>Buffer.from([1]),open:()=>true});assert.equal(malformed.counts.ERROR,1);assert.throws(()=>verifyContract(core(),{seal:async()=>Buffer.from([1]),open:()=>null}));const promise=verifyContract(core(),{seal:()=>Promise.reject(Error('not logged')),open:()=>null});assert.equal(promise.counts.ERROR,1);
});
test('adapter that ignores key, context and tampering fails negatives; inputs copied',()=>{
 const bad={seal(p){return Buffer.concat([Buffer.from([1]),p]);},open(e){return e.subarray(1);}};const r=verifyContract(core(),bad);assert.equal(r.checks[0].status,'VERIFIED');assert.equal(r.counts.FAILED,3);assert.equal(r.gate,false);
 const mutating={seal(p,{key}){const out=Buffer.concat([Buffer.from([1]),p]);p.fill(0);key.fill(0);return out;},open(e){const p=Buffer.from(e.subarray(1));e.fill(0);return p;}};const m=verifyContract(core(),mutating);assert.equal(m.checks[0].status,'VERIFIED');assert.equal(m.counts.FAILED,3);
});
test('operational exceptions on negatives are errors, not expected rejections',()=>{
 const bad={seal(p){return Buffer.concat([Buffer.from([1]),p]);},open(e,{context}){if(context.endsWith('/other'))throw Error('SENSITIVE_ERROR');return e.subarray(1);}};const r=verifyContract(core(),bad);assert.equal(r.checks.find(c=>c.id==='wrong_context_rejection').status,'ERROR');assert.ok(!JSON.stringify(r).includes('SENSITIVE_ERROR'));
});
test('CLI status and demo exit codes; no source execution or implicit writes',t=>{
 const d=fixture(t);fs.writeFileSync(path.join(d,'app.mjs'),'throw new Error("NEVER_RUN");');assert.equal(cli('contract',d).status,2);assert.equal(cli('contract',d,'--init').status,0);assert.equal(fs.existsSync(path.join(d,CONTRACT_FILE)),false);assert.equal(cli('contract',d,'--init','--apply').status,0);let r=cli('contract',d);assert.equal(r.status,2);assert.equal(JSON.parse(r.stdout).counts.UNVERIFIED,4);assert.equal(cli('contract',d,'--apply').status,1);assert.equal(cli('contract',d,'--init','--init').status,1);assert.equal(cli('contract-demo',d).status,0);r=cli('contract-demo',d,'--omit-context');assert.equal(r.status,2);assert.equal(JSON.parse(r.stdout).counts.FAILED,1);assert.equal(cli('contract-demo',d,'--exec').status,1);assert.deepEqual(fs.readdirSync(d).sort(),[CONTRACT_FILE,'app.mjs'].sort());
});
test('MCP contract status only, cannot override root or run a demo',t=>{
 const d=fixture(t);initContract(d,{apply:true});const messages=[{id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}},{method:'notifications/initialized'},{id:2,method:'tools/list'},{id:3,method:'tools/call',params:{name:'contract_status',arguments:{}}},{id:4,method:'tools/call',params:{name:'contract_status',arguments:{directory:'/'}}},{id:5,method:'tools/call',params:{name:'contract-demo',arguments:{}}}].map(m=>JSON.stringify({jsonrpc:'2.0',...m})).join('\n')+'\n';const r=spawnSync(process.execPath,['bin/kryptweave.mjs','mcp',d],{input:messages,encoding:'utf8',timeout:15000});assert.equal(r.status,0,r.stderr);const a=r.stdout.trim().split('\n').map(JSON.parse);assert.equal(a[1].result.tools.length,10);assert.equal(a[1].result.tools.find(t=>t.name==='contract_status').annotations.readOnlyHint,true);const status=JSON.parse(a[2].result.content[0].text);assert.equal(status.counts.UNVERIFIED,4);assert.equal(status.gate,false);assert.equal(a[3].error.code,-32602);assert.equal(a[4].error.code,-32602);
});
