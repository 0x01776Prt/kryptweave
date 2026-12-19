import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {createCryptoFirewall,validateFirewallPolicy,generateKey,seal,open,hash,generatePQKeys,generatePQSigningKeys} from '../src/index.mjs';
import {terminal} from '../src/terminal.mjs';
const policy=(allow=['seal','open'],contextRoot='tenant/demo')=>({schema:'kw-firewall-v1',allow,contextRoot});
const ctx='tenant/demo/record/1';
test('runtime firewall uses existing symmetric wire format and exact configured keys',()=>{
 const key=generateKey(),f=createCryptoFirewall(policy(),{symmetric:key});
 const record=f.seal('synthetic',ctx);assert.match(record,/^kws1\./);assert.equal(open(record,{key,context:ctx}).toString(),'synthetic');
 assert.equal(f.open(seal('native',{key,context:ctx}),ctx).toString(),'native');
 assert.throws(()=>f.open(seal('other',{key:generateKey(),context:ctx}),ctx));
 assert.throws(()=>f.open(record,'tenant/demo/record/2'));
});
test('deny by default, no fallbacks and async operations reject before provider work',async()=>{
 const f=createCryptoFirewall(policy([]),{});
 for(const op of ['seal','open','pqSeal','pqOpen','pqSign','pqVerify','hash'])assert.throws(()=>f[op](),/operation denied/);
 await assert.rejects(f.hashPassword('synthetic'),/operation denied/);await assert.rejects(f.verifyPassword('synthetic','bad'),/operation denied/);
 const w=createCryptoFirewall(policy(['seal']),{symmetric:generateKey()});assert.throws(()=>w.open('bad',ctx),/operation denied/);
});
test('namespace boundaries reject aliases, traversal, Unicode, whitespace and invalid lengths',()=>{
 const f=createCryptoFirewall(policy(),{symmetric:generateKey()});
 for(const context of ['tenant/demo-other','tenant/dem','tenant/demo/../other','tenant/demo//x','tenant/demo/','tenant/demo/é','tenant/demo/x\n','tenant/demo/x y','tenant/demo/'+ 'x'.repeat(1024),undefined,{}])assert.throws(()=>f.seal('synthetic',context),/context denied/);
 assert.equal(f.open(f.seal('root','tenant/demo'),'tenant/demo').toString(),'root');
});
test('policy and bindings are copied; operations and key roles cannot be widened by configuration mutation',()=>{
 const p=policy(['seal']),key=generateKey(),bindings={symmetric:key},f=createCryptoFirewall(p,bindings);p.allow.push('open');p.contextRoot='other';bindings.symmetric=generateKey();
 assert.throws(()=>f.open('bad',ctx),/operation denied/);assert.throws(()=>f.seal('x','other'),/context denied/);assert.throws(()=>f.policy.allow.push('open'));assert.throws(()=>{f.seal=()=>'';});
 assert.equal(open(f.seal('x',ctx),{key,context:ctx}).toString(),'x');
});
test('invalid policy and missing, extra or wrong key roles fail during initialization',()=>{
 for(const p of [null,policy(['seal','seal']),policy(['toString']),policy(['aes-128-cbc']),policy([],''),policy([],'a/../b'),{...policy(),fallback:true},{...policy(),schema:'unknown'},policy(Array(1))])assert.throws(()=>validateFirewallPolicy(p));
 for(const bindings of [{},{symmetric:c.createSecretKey(Buffer.alloc(16))},{symmetric:c.generateKeyPairSync('ed25519').privateKey},{symmetric:generateKey(),signPrivate:generateKey()}])assert.throws(()=>createCryptoFirewall(policy(),bindings));
 assert.throws(()=>createCryptoFirewall(policy(['pqSign']),{signPrivate:c.generateKeyPairSync('ed25519').privateKey}));
});
test('hash and password policy preserves underlying records and does not accept context as authorization',async()=>{
 const f=createCryptoFirewall(policy(['hash','hashPassword','verifyPassword']),{});assert.equal(f.hash('synthetic'),hash('synthetic'));
 const r=await f.hashPassword('synthetic');assert.match(r,/^kwp1\./);assert.equal(await f.verifyPassword('synthetic',r),true);assert.equal(await f.verifyPassword('wrong',r),false);
});
test('native PQ roles and wire profiles are enforced; no wrong-role bindings',{skip:typeof c.encapsulate!=='function'||typeof c.decapsulate!=='function'},()=>{
 const kem=generatePQKeys(),sig=generatePQSigningKeys(),bindings={kemPublic:kem.publicKey,kemPrivate:kem.privateKey,signPublic:sig.publicKey,signPrivate:sig.privateKey};
 const f=createCryptoFirewall(policy(['pqSeal','pqOpen','pqSign','pqVerify']),bindings);const r=f.pqSeal('synthetic',ctx);assert.match(r,/^kwq1\./);assert.equal(f.pqOpen(r,ctx).toString(),'synthetic');const s=f.pqSign('synthetic',ctx);assert.match(s,/^kwd1\./);assert.equal(f.pqVerify('synthetic',s,ctx),true);assert.equal(f.pqVerify('changed',s,ctx),false);
 assert.throws(()=>createCryptoFirewall(policy(['pqSeal']),{kemPublic:kem.privateKey}));assert.throws(()=>createCryptoFirewall(policy(['pqVerify']),{signPublic:sig.privateKey}));assert.throws(()=>f.pqOpen(r,'other'),/context denied/);assert.throws(()=>f.open(r,ctx),/operation denied/);
});
test('CLI emits only a validated policy and terminal exposes the read-only guide',async()=>{
 const run=(...args)=>spawnSync(process.execPath,['bin/kryptweave.mjs','firewall-policy',...args],{encoding:'utf8'});
 const r=run('--allow=seal,open','--context-root=tenant/demo');assert.equal(r.status,0,r.stderr);assert.deepEqual(JSON.parse(r.stdout),policy());
 assert.deepEqual(JSON.parse(run('--allow=','--context-root=tenant/demo').stdout).allow,[]);
 for(const args of [['--allow=seal'],['--allow=unknown','--context-root=tenant/demo'],['--allow=seal','--allow=open'],['--allow=seal','--context-root=tenant/demo','--key=secret']])assert.notEqual(run(...args).status,0);
 const answers=['31','0'],lines=[];await terminal('.', {ask:async()=>answers.shift(),print:s=>lines.push(s)});assert.match(lines.join('\n'),/Runtime crypto policy guide/);assert.match(lines.join('\n'),/no global interception/);
});
