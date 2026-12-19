// Controlled defect campaigns for reviewed synthetic adapters, never edits application code.
import {veritasDemo,verifyApplication} from './veritas.mjs';
import {readContract} from './contract.mjs';
export const mutations=Object.freeze([
  Object.freeze({variant:'context',claim:'wrong_context_rejection'}),
  Object.freeze({variant:'plaintext',claim:'plaintext_persistence'}),
  Object.freeze({variant:'tenant',claim:'tenant_authorization'}),
  Object.freeze({variant:'rotation',claim:'key_rotation'}),
  Object.freeze({variant:'backup',claim:'backup_recovery'}),
  Object.freeze({variant:'volatile',claim:'restart_recovery'})
]);
export function classifyMutation(report,claim){
  const row=report.checks.find(c=>c.id===claim);
  if(report.adapterEntryChanged||report.checks.some(c=>c.status==='ERROR')||!row||!['FAILED','VERIFIED'].includes(row.status))return 'INCONCLUSIVE';
  return row.status==='FAILED'?'DETECTED':'NOT_DETECTED';
}
export function immuneCampaign({directory,adapter,allowExec=false,only}={}){
  if(directory!==undefined&&allowExec!==true)throw Error('IMMUNE requires --allow-exec for reviewed synthetic adapters.');
  if(only!==undefined&&!mutations.some(m=>m.variant===only))throw Error('Unknown mutation.');
  const execute=directory===undefined?variant=>veritasDemo({defect:variant}):variant=>verifyApplication(directory,{adapter,allowExec:true,variant});
  const claims=directory===undefined?null:readContract(directory).claims;
  const selected=mutations.filter(m=>only===undefined||m.variant===only);
  const baseline=execute('none');const cases=[];
  for(const m of selected){
    if(!baseline.gate||(claims&&!claims.includes(m.claim))){cases.push({...m,status:'INCONCLUSIVE',reason:!baseline.gate?'baseline_blocked':'claim_not_declared'});continue;}
    const result=execute(m.variant);
    const stable=result.adapterEntrySha256===baseline.adapterEntrySha256&&result.contractSha256===baseline.contractSha256;
    const status=stable?classifyMutation(result,m.claim):'INCONCLUSIVE';
    cases.push({...m,status,checks:result.checks.map(({id,status})=>({id,status})),workerInvocations:result.execution.workerInvocations});
  }
  const detected=cases.filter(c=>c.status==='DETECTED').length;
  return {schema:'kw-immune-v1',scope:directory===undefined?'bundled_synthetic_fixture':'explicit_trusted_adapter_variants',baselineGate:baseline.gate,cases,detected,selected:cases.length,gate:baseline.gate&&cases.length>0&&detected===cases.length,productionVerified:false,note:'Detection of requested synthetic defects only. Adapter implements variant semantics; not independent fault injection or a security score. No source edits or key changes outside trusted adapter behavior.'};
}
