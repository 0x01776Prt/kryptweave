import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {createSpectre,spectreDemo,readSpectreReport} from '../src/spectre.mjs';
import {classifyMutation,immuneCampaign} from '../src/immune.mjs';
import {cryptoAtlas} from '../src/atlas.mjs';
import {evolvePlan,evolveDemo} from '../src/evolve.mjs';
import {twinVerify} from '../src/twin.mjs';
import {sovereignGate,sovereignReview} from '../src/sovereign.mjs';
import {captureEvidence,inspectEvidence,compareEvidence} from '../src/evidence.mjs';
import {contractClaims} from '../src/contract.mjs';
import {initProject} from '../src/project.mjs';
import {pqStatus} from '../src/pq.mjs';
const cli=fileURLToPath(new URL('../bin/kryptweave.mjs',import.meta.url));
const source=fs.readFileSync(new URL('../src/veritas-demo-app.mjs',import.meta.url),'utf8').replace("import {isDemoAuthRejection} from './contract-demo.mjs';","const isDemoAuthRejection=e=>e instanceof Error&&(e.code==='ERR_OSSL_BAD_DECRYPT'||(e.code===undefined&&e.message==='Unsupported state or unable to authenticate data'));");
function scratch(t){const dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'kw-sovereign-test-')));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));return dir;}
function git(root,...args){const env={...Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('GIT_'))),GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'};const r=spawnSync('git',['-c','core.hooksPath=/dev/null','-c','commit.gpgsign=false',...args],{cwd:root,env,encoding:'utf8',timeout:10000});assert.equal(r.status,0,r.stderr);}
function fixture(t,{ignoreVariant=false}={}){const tmp=scratch(t),root=path.join(tmp,'project');fs.mkdirSync(root);fs.writeFileSync(path.join(root,'app.mjs'),source);const adapter='adapter.mjs';fs.writeFileSync(path.join(root,adapter),ignoreVariant?"import {handle as run} from './app.mjs'; export const handle=r=>run({...r,variant:'none'});\n":"export {handle} from './app.mjs';\n");fs.writeFileSync(path.join(root,'kryptweave.contract.json'),JSON.stringify({schema:'kw-contract-v1',claims:contractClaims.slice(0,4)}));git(root,'init','-q');git(root,'config','user.name','Synthetic Test');git(root,'config','user.email','test@example.invalid');git(root,'add','.');git(root,'commit','-qm','baseline');return {root,tmp,adapter};}
const run=(...args)=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout:30000});
test('Spectre reuse, different keys, decrypt, budget, closed state',()=>{
 const s=createSpectre({maxOperations:4}),a=randomBytes(32),b=randomBytes(32),n=randomBytes(12);
 assert.equal(s.report().gate,false);s.createCipher(a,n);s.createDecipher(a,n);s.createCipher(b,n);assert.equal(s.report().gate,true);
 assert.throws(()=>s.createCipher(a,n),/repeated/);assert.equal(s.report().observedNonceReuse,1);assert.equal(s.report().blockedReuse,1);assert.equal(s.report().gate,false);assert.throws(()=>s.createCipher(a,randomBytes(12)),/budget/);assert.equal(s.report().budgetExceeded,1);assert.ok(!JSON.stringify(s.report()).includes(a.toString('hex')));s.close();assert.throws(()=>s.createCipher(a,n),/closed/);
 assert.equal(spectreDemo().gate,true);assert.equal(spectreDemo({repeat:true}).gate,false);const o=createSpectre({blockReuse:false});o.createCipher(a,n);o.createCipher(a,n);assert.equal(o.report().blockedReuse,0);assert.equal(o.report().gate,false);o.close();
});
test('Atlas static graph, validated unbound runtime aggregates and migration review',t=>{
 const tmp=scratch(t);fs.writeFileSync(path.join(tmp,'main.js'),"const algorithm = 'RSA'; const cipher = 'aes-256-gcm';\n");const report=path.join(tmp,'runtime.json');fs.writeFileSync(report,JSON.stringify(spectreDemo()));const graph=cryptoAtlas(tmp,{runtimeFile:report});assert.ok(graph.nodes.some(n=>n.kind==='algorithm_candidate'&&n.label==='RSA'));assert.ok(graph.edges.every(e=>e.relation==='heuristic_reference'));assert.equal(graph.runtime.sourceBinding,false);assert.equal(graph.runtime.aggregate.encrypt,1);assert.equal(evolvePlan(tmp).gate,false);assert.ok(evolvePlan(tmp).actions.some(a=>a.requiredEvidence.includes('historical_read_or_verify')));
 fs.writeFileSync(report,JSON.stringify({...spectreDemo(),key:'not allowed'}));assert.throws(()=>readSpectreReport(report),/Invalid Spectre/);fs.writeFileSync(report,JSON.stringify({...spectreDemo(),gate:false}));assert.throws(()=>readSpectreReport(report),/Invalid Spectre/);assert.equal(sovereignReview(tmp).gate,false);
});
test('Mutation classification fails closed on error, missing claim or changed adapter',()=>{
 const r=status=>({checks:[{id:'x',status}],adapterEntryChanged:false});for(const [a,b] of [['FAILED','DETECTED'],['VERIFIED','NOT_DETECTED'],['ERROR','INCONCLUSIVE'],['UNVERIFIED','INCONCLUSIVE']])assert.equal(classifyMutation(r(a),'x'),b);assert.equal(classifyMutation(r('FAILED'),'y'),'INCONCLUSIVE');assert.equal(classifyMutation({...r('FAILED'),adapterEntryChanged:true},'x'),'INCONCLUSIVE');assert.equal(classifyMutation({checks:[{id:'x',status:'FAILED'},{id:'y',status:'ERROR'}]},'x'),'INCONCLUSIVE');assert.throws(()=>immuneCampaign({directory:'.'}),/allow-exec/);
});
test('IMMUNE detects real variant and rejects an adapter ignoring variants',t=>{
 const a=fixture(t),b=fixture(t,{ignoreVariant:true});const good=immuneCampaign({directory:a.root,adapter:a.adapter,allowExec:true,only:'context'});assert.equal(good.gate,true);assert.equal(good.cases[0].status,'DETECTED');const ignored=immuneCampaign({directory:b.root,adapter:b.adapter,allowExec:true,only:'context'});assert.equal(ignored.gate,false);assert.equal(ignored.cases[0].status,'NOT_DETECTED');
});
test('TWIN actual Git snapshot, linked path refusal and scratch tamper detection',t=>{
 const {root,adapter}=fixture(t);assert.throws(()=>twinVerify(root,{adapter}),/allow-exec/);const before=fs.readFileSync(path.join(root,'app.mjs'));const good=twinVerify(root,{adapter,allowExec:true});assert.equal(good.gate,true);assert.equal(good.sourceStable,true);assert.equal(good.twinStable,true);assert.deepEqual(fs.readFileSync(path.join(root,'app.mjs')),before);
 fs.symlinkSync('app.mjs',path.join(root,'linked.mjs'));assert.throws(()=>twinVerify(root,{adapter,allowExec:true}),/Linked/);fs.unlinkSync(path.join(root,'linked.mjs'));
 fs.appendFileSync(path.join(root,adapter),"\nimport fs from 'node:fs'; fs.writeFileSync(new URL('./changed.txt',import.meta.url),'synthetic');\n");const changed=twinVerify(root,{adapter,allowExec:true});assert.equal(changed.gate,false);assert.equal(changed.twinStable,false);assert.equal(changed.sourceStable,true);assert.equal(fs.existsSync(path.join(root,'changed.txt')),false);
});
test('Sovereign combines policy and source-bound evidence and blocks drift',t=>{
 const {root,tmp,adapter}=fixture(t);const base=path.join(tmp,'base.json');initProject(root,{apply:true});const a=captureEvidence(root,{adapter,allowExec:true,output:base});assert.equal(a.body.gate,true);assert.equal(a.body.toolVersion,'0.30.0');assert.equal(inspectEvidence(base).sha256,a.sha256);
 const gate=sovereignGate(root,base,base);assert.equal(gate.evidence.gate,true);assert.equal(gate.current.gate,true);assert.equal(gate.gate,true,JSON.stringify(gate.blockers));assert.equal(a.body.policy.state,'valid');fs.appendFileSync(path.join(root,'app.mjs'),'\n// changed\n');const drift=sovereignGate(root,base,base);assert.equal(drift.gate,false);assert.ok(drift.blockers.includes('current_evidence_stale_or_blocked'));
});
test('Native PQ rehearsal passes or explicitly reports unavailable provider',()=>{const r=evolveDemo();assert.equal(r.productionVerified,false);if(r.status==='UNVERIFIED'){assert.equal(pqStatus().available,false);assert.equal(r.gate,false);assert.equal(r.reason,'native_ml_dsa_unavailable');}else{assert.equal(r.gate,true);assert.equal(r.checks.length,8);assert.equal(r.signatureBytes.current,3309);}});
test('CLI permission checks and MCP read-only discovery',t=>{
 const tmp=scratch(t);fs.writeFileSync(path.join(tmp,'main.js'),"const algorithm='RSA';");assert.equal(run('twin',tmp,'--adapter=app.mjs').status,1);assert.equal(run('immune',tmp,'--adapter=app.mjs').status,1);assert.equal(run('spectre-demo','--repeat').status,2);assert.equal(run('spectre-demo').status,0);assert.equal(run('atlas',tmp).status,0);assert.equal(run('evolve','plan',tmp).status,0);
 const messages=[{id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}},{method:'notifications/initialized'},{id:2,method:'tools/list'},{id:3,method:'tools/call',params:{name:'crypto_atlas',arguments:{}}},{id:4,method:'tools/call',params:{name:'evolve_plan',arguments:{}}},{id:5,method:'tools/call',params:{name:'twin',arguments:{}}},{id:6,method:'tools/call',params:{name:'crypto_atlas',arguments:{directory:'/'}}}].map(m=>JSON.stringify({jsonrpc:'2.0',...m})).join('\n')+'\n';const r=spawnSync(process.execPath,[cli,'mcp',tmp],{input:messages,encoding:'utf8',timeout:15000});assert.equal(r.status,0,r.stderr);const res=r.stdout.trim().split('\n').map(JSON.parse);assert.equal(res[1].result.tools.length,10);assert.ok(res[1].result.tools.every(x=>x.annotations.readOnlyHint));assert.equal(JSON.parse(res[2].result.content[0].text).schema,'kw-atlas-v1');assert.equal(JSON.parse(res[3].result.content[0].text).gate,false);assert.equal(res[4].error.code,-32602);assert.equal(res[5].error.code,-32602);
});

test('A changed or ignored policy cannot silently establish a new approved baseline',t=>{
 const {root,tmp,adapter}=fixture(t);const before=path.join(tmp,'before.json'),after=path.join(tmp,'after.json');initProject(root,{profile:'strict',apply:true});captureEvidence(root,{adapter,allowExec:true,output:before});const file=path.join(root,'kryptweave.policy.json');const p=JSON.parse(fs.readFileSync(file));p.failOn='high';fs.writeFileSync(file,JSON.stringify(p));captureEvidence(root,{adapter,allowExec:true,output:after});assert.ok(compareEvidence(before,after).mismatches.includes('policy_identity'));assert.ok(sovereignGate(root,before,after).blockers.includes('approved_policy_identity_missing_or_changed'));
 fs.writeFileSync(path.join(root,'.gitignore'),'kryptweave.policy.json\n');const ignored=path.join(tmp,'ignored.json');const receipt=captureEvidence(root,{adapter,allowExec:true,output:ignored});assert.equal(receipt.body.policy.state,'ignored');assert.equal(sovereignGate(root,ignored,ignored).gate,false);
});
