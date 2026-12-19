import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {project,initProject,readPolicy} from './project.mjs';
import {integration} from './integration.mjs';
import {audit,gate} from './audit.mjs';
import {pqStatus} from './pq.mjs';

// A staged workflow, not a new cryptographic primitive or a source rewriter.
export function autopilot(directory,{stack='auto',profile='standard',stage,expect}={}){
  if((stage!==undefined)!==(expect!==undefined)||stage!==undefined&&(!['policy','integration'].includes(stage)||typeof expect!=='string'||!/^[a-f0-9]{64}$/.test(expect)))throw Error('Select one stage and its exact preview ID.');
  const root=project(directory),identity=fs.statSync(root);
  const proposed=initProject(root,{profile});
  const bundle=integration(root,{stack});
  const report=audit(root);
  let effective=null,policyState='missing';
  if(proposed.exists){try{effective=readPolicy(root);policyState='valid';}catch{policyState='invalid';}}
  const runtime=pqStatus(),consistent=bundle.scan.files===report.stats.files&&bundle.scan.incomplete===report.stats.truncated&&JSON.stringify(bundle.scan.counts)===JSON.stringify(report.counts);
  const coverage=consistent&&!report.stats.truncated&&report.stats.files>0;
  const policyGate=effective?coverage&&gate(report,effective.failOn)&&(!effective.requireNativePQ||runtime.available):false;
  const metadataOK=Object.values(bundle.inputs).every(s=>s==='read'||s==='absent')&&!bundle.fieldLimit;
  const stages=[
    {id:'policy',status:policyState==='missing'?'available':policyState==='valid'?'exists':'blocked',action:'Create one new policy; never overwrite an existing policy.'},
    {id:'integration',status:bundle.exists?'exists':policyState==='valid'&&coverage&&metadataOK&&bundle.stack!=='none'?'available':'blocked',action:'Create reviewed helper bundle only; no app code, dependency or data changes.'},
    {id:'wire-application',status:'manual',action:'Review helper code, provision managed keys and connect only authorized server-side service functions.'},
    {id:'verify-application',status:'manual',action:'Run application tests, protect, and watch. Review findings even when the gate passes.'}
  ];
  const preview={schema:'kw-autopilot-v1',project:root,stack:bundle.stack,frameworks:bundle.frameworkHints,policy:{state:policyState,effective,proposed:policyState==='missing'?proposed.policy:null,gate:policyGate},scan:{files:report.stats.files,counts:report.counts,coverage,findings:report.findings},runtime:{nativePQ:runtime.available},candidates:bundle.candidates,integration:{exists:bundle.exists,metadataOK,inputs:bundle.inputs,files:bundle.files,id:bundle.id},stages,note:'Preview only. Findings and metadata are heuristic. No project execution, database access, key generation or automatic migration. IDs bind the displayed plan, not every source byte.'};
  const id=createHash('sha256').update(JSON.stringify({preview,identity:[identity.dev,identity.ino]})).digest('hex');
  if(stage===undefined)return {...preview,id};
  if(id!==expect)throw Error('Stale Autopilot plan; generate a new preview.');
  if(stages.find(s=>s.id===stage).status!=='available')throw Error('Autopilot stage is not available; review prerequisites.');
  const now=fs.lstatSync(root);if(!now.isDirectory()||now.dev!==identity.dev||now.ino!==identity.ino||fs.realpathSync(root)!==root)throw Error('Project root changed.');
  const result=stage==='policy'?initProject(root,{profile,apply:true}):integration(root,{stack,apply:true,expect:bundle.id});
  return {schema:'kw-autopilot-stage-v1',id,stage,result,note:'Only the selected stage was applied. Generate a fresh preview before the next stage. No existing source files were changed.'};
}
export function formatAutopilot(p){
  const rows=['KRYPTWEAVE AUTOPILOT | REVIEWED STAGES',`Project: ${JSON.stringify(p.project)}`,`Stack: ${p.stack} | Frameworks: ${p.frameworks.join(', ')||'unknown'}`,`Files ${p.scan.files} | High ${p.scan.counts.high} | Medium ${p.scan.counts.medium} | Coverage ${p.scan.coverage?'within limits':'incomplete/empty'}`,`Policy: ${p.policy.state} | Gate: ${p.policy.gate?'PASS':'NOT PASSED'} | Native PQ: ${p.runtime.nativePQ?'READY':'UNAVAILABLE'}`];
  for(const f of p.scan.findings.slice(0,20))rows.push(`[${f.severity.toUpperCase()}] ${f.id} ${JSON.stringify(f.file)}:${f.line} — ${f.title}`);
  if(p.scan.findings.length>20)rows.push('More findings in JSON output.');
  rows.push(`Candidate fields: ${p.candidates.length}`);
  for(const f of p.candidates.slice(0,20))rows.push(`  ${f.model}.${f.field} | ${f.category}`);
  for(const s of p.stages)rows.push(`[${s.status.toUpperCase()}] ${s.id}: ${s.action}`);
  rows.push(`Preview ID: ${p.id}`,p.note);return rows.join('\n');
}
