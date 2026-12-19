import {securityCheck} from './agent-ready.mjs';
import {contractStatus} from './contract.mjs';
import {cryptoAtlas} from './atlas.mjs';
import {evolvePlan,evolveDemo} from './evolve.mjs';
import {compareEvidence,evidenceStatus,inspectEvidence} from './evidence.mjs';
import {immuneCampaign} from './immune.mjs';
import {spectreDemo} from './spectre.mjs';
export function sovereignReview(directory){
  const check=securityCheck(directory),contract=contractStatus(directory);
  return {schema:'kw-sovereign-review-v1',scope:'read_only_review',check,contract,atlas:cryptoAtlas(directory),migration:evolvePlan(directory),gate:false,productionVerified:false,note:'Review only. No behavior tests executed. Use a trusted synthetic adapter and compare evidence separately.'};
}
export function sovereignGate(directory,baseline,current){
  const check=securityCheck(directory),diff=compareEvidence(baseline,current),status=evidenceStatus(directory,current);
  const a=inspectEvidence(baseline),b=inspectEvidence(current),base=a.body,candidate=b.body;
  const blockers=[];if(a.sha256!==diff.baselineSha256||b.sha256!==diff.currentSha256||b.sha256!==status.receiptSha256)blockers.push('receipt_changed_during_review');if(base.policy?.state!=='valid'||candidate.policy?.state!=='valid'||base.policy.sha256!==candidate.policy.sha256)blockers.push('approved_policy_identity_missing_or_changed');if(check.status!=='POLICY_GATE_PASSED')blockers.push('static_policy_blocked');if(!diff.gate)blockers.push('evidence_comparison_blocked');if(!status.gate)blockers.push('current_evidence_stale_or_blocked');
  return {schema:'kw-sovereign-gate-v1',scope:'local_policy_and_unsigned_synthetic_receipts',checkStatus:check.status,evidence:diff,current:status,blockers,gate:blockers.length===0,productionVerified:false,note:'Local review gate only; baseline trust, independent tests and production assurance are outside scope.'};
}
export function sovereignDemo(){
  const immune=immuneCampaign(),spectre=spectreDemo(),negative=spectreDemo({repeat:true}),evolve=evolveDemo();
  return {schema:'kw-sovereign-demo-v1',scope:'bundled_synthetic_controls',immune,spectre,spectreNegative:negative,evolve,gate:immune.gate&&spectre.gate&&!negative.gate&&negative.blockedReuse===1&&evolve.gate,productionVerified:false,note:'Bundled demonstration, not a test of any user project. Missing native PQ blocks this demo.'};
}
