import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { securityCheck, agentSetup } from '../src/agent-ready.mjs';
import { initProject } from '../src/project.mjs';
import { pqStatus } from '../src/pq.mjs';
function fixture(t, source='const n = 42;') {
  const d=fs.mkdtempSync(path.join(os.tmpdir(),"kw agent's "));
  t.after(()=>fs.rmSync(d,{recursive:true,force:true}));
  if(source!==null)fs.writeFileSync(path.join(d,'app.js'),source);
  return d;
}
function cli(...args){return spawnSync(process.execPath,['bin/kryptweave.mjs',...args],{encoding:'utf8',timeout:30000});}
test('clean source without an approved policy cannot pass; check never writes',t=>{
  const d=fixture(t),before=fs.readdirSync(d);
  const r=securityCheck(d);assert.equal(r.status,'REVIEW_REQUIRED');assert.ok(r.blockers.includes('policy_missing'));assert.equal(r.coverage,true);assert.deepEqual(fs.readdirSync(d),before);
  initProject(d,{apply:true});assert.equal(securityCheck(d).status,'POLICY_GATE_PASSED');
});
test('high findings, invalid policy and empty or malformed coverage fail closed',t=>{
  const d=fixture(t,'const secretKey = "SYNTHETIC_NOT_A_REAL_SECRET_2026";');initProject(d,{apply:true});let r=securityCheck(d);assert.equal(r.status,'REVIEW_REQUIRED');assert.ok(r.blockers.includes('findings_at_policy_threshold'));assert.ok(!JSON.stringify(r).includes('SYNTHETIC_NOT_A_REAL_SECRET_2026'));
  fs.writeFileSync(path.join(d,'kryptweave.policy.json'),'bad');assert.ok(securityCheck(d).blockers.includes('policy_invalid'));
  const empty=fixture(t,null);initProject(empty,{apply:true});assert.ok(securityCheck(empty).blockers.includes('scan_incomplete_or_empty'));
  const broken=fixture(t,'const = ;');initProject(broken,{apply:true});assert.ok(securityCheck(broken).blockers.includes('scan_incomplete_or_empty'));
});
test('policy threshold respected and summary is bounded without dropping full counts',t=>{
  const d=fixture(t,Array.from({length:25},(_,i)=>`const v${i}=require('node:crypto').createHash('sha256');`).join('\n'));initProject(d,{apply:true});const r=securityCheck(d);assert.equal(r.status,'POLICY_GATE_PASSED');assert.ok(r.counts.info>=25);assert.equal(r.findings.length,20);assert.ok(r.remainingFindings>=5);
  fs.writeFileSync(path.join(d,'kryptweave.policy.json'),JSON.stringify({schema:'kw-policy-v1',failOn:'info',requireNativePQ:false}));assert.equal(securityCheck(d).status,'REVIEW_REQUIRED');
});
test('CLI exit status and JSON distinguish review, success and misuse',t=>{
  const d=fixture(t);let r=cli('check',d,'--json');assert.equal(r.status,2,r.stderr);assert.equal(JSON.parse(r.stdout).policy.state,'missing');initProject(d,{apply:true});r=cli('check',d,'--json');assert.equal(r.status,0,r.stderr);assert.equal(JSON.parse(r.stdout).status,'POLICY_GATE_PASSED');assert.equal(cli('check',d,'--bogus').status,1);
});
test('agent setup runs real local protocol probe and prints quoted local-only configuration without writes',t=>{
  const d=fixture(t),before=fs.readdirSync(d);const r=agentSetup(d);assert.equal(r.probe.status,'PASS');assert.equal(r.probe.tools.length,10);assert.ok(r.probe.tools.includes('security_check'));assert.equal(r.config.mcpServers.kryptweave.args.at(-1),fs.realpathSync(d));assert.ok(r.claude.argv.includes('local'));assert.ok(r.claude.argv.includes('--'));if(process.platform!=='win32')assert.ok(r.claude.posixCommand.includes("'\\''"));assert.deepEqual(fs.readdirSync(d),before);
});
test('MCP security_check returns genuine review and rejects project override',t=>{
  const d=fixture(t),input=[{id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}},{method:'notifications/initialized'},{id:2,method:'tools/call',params:{name:'security_check',arguments:{}}},{id:3,method:'tools/call',params:{name:'security_check',arguments:{directory:'/'}}}].map(x=>JSON.stringify({jsonrpc:'2.0',...x})).join('\n')+'\n';const r=spawnSync(process.execPath,['bin/kryptweave.mjs','mcp',d],{input,encoding:'utf8',timeout:15000});assert.equal(r.status,0,r.stderr);const replies=r.stdout.trim().split('\n').map(JSON.parse);assert.equal(JSON.parse(replies[1].result.content[0].text).status,'REVIEW_REQUIRED');assert.equal(replies[2].error.code,-32602);
});

test('PQ policy checks the actual local provider rather than assuming readiness',t=>{
  const d=fixture(t);initProject(d,{profile:'pq',apply:true});const r=securityCheck(d);const available=pqStatus().available;assert.equal(r.nativePQ,available);assert.equal(r.status,available?'POLICY_GATE_PASSED':'REVIEW_REQUIRED');assert.equal(r.blockers.includes('native_pq_unavailable'),!available);
});
