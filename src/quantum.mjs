import {cryptoInventory} from './sentinel.mjs';
const priorities={
  'pq-migration-review':1,'legacy-review':2,'implementation-review':3,'context-review':4
};
const property=(name,value)=>({name:`kryptweave:${name}`,value:String(value)});
export function quantumPlan(directory){
  const inv=cryptoInventory(directory);
  const actions=inv.groups.map(g=>({...g,priority:priorities[g.review],status:'manual-review',
    questions:g.review==='pq-migration-review'?['Is this used for signatures, key establishment or another purpose?','What protocols, peers and providers depend on it?','How long must the protected information remain confidential or signatures verifiable?']:['Confirm purpose, actual parameters, provider and deployment.']})).sort((a,b)=>a.priority-b.priority||a.ruleId.localeCompare(b.ruleId));
  return {schema:'kw-quantum-plan-v1',mode:'read-only',coverage:inv.completeWithinScanLimits?'bounded-scan-complete':'incomplete-or-empty',stats:inv.stats,
    summary:{familyMatches:actions.reduce((n,g)=>n+g.matches,0),publicKeyReviewMatches:actions.filter(g=>g.review==='pq-migration-review').reduce((n,g)=>n+g.matches,0),legacyReviewMatches:actions.filter(g=>g.review==='legacy-review').reduce((n,g)=>n+g.matches,0)},
    actions,checklist:['Confirm algorithm, purpose, key size, protocol, provider, dependencies and runtime deployment.','Inventory data retention, confidentiality lifetime and migration constraints with the system owner.','Select a reviewed protocol-specific migration path and test interoperability, key recovery and rollback.','Do not automatically replace SHA-256, alter stored data, or remove historical keys.'],
    note:'Priorities are review ordering, not assessed risk. Source hints only; no readiness certification or automatic migration. Excluded paths, dynamic calls and runtime dependencies may be missed.'};
}
export function cryptoBom(plan){
  const assets=new Map();let unresolved=0;
  for(const group of plan.actions){
    for(const loc of group.locations){
      if(!loc.algorithms?.length){unresolved++;continue;}
      for(const name of loc.algorithms){
        // Only allowlisted AST labels are supplied by cryptoInventory. No source text.
        if(!assets.has(name))assets.set(name,{locations:new Map(),rules:new Set()});
        const asset=assets.get(name);asset.rules.add(group.ruleId);
        asset.locations.set(loc.file,{location:loc.file});
      }
    }
  }
  const components=[...assets].sort(([a],[b])=>a.localeCompare(b,'en')).map(([name,asset])=>({
    type:'cryptographic-asset','bom-ref':`kw:algorithm:${name.toLowerCase()}`,name,
    cryptoProperties:{assetType:'algorithm'},
    evidence:{occurrences:[...asset.locations.values()].sort((a,b)=>a.location.localeCompare(b.location,'en'))},
    properties:[property('confidence','heuristic-candidate'),property('rules',[...asset.rules].sort().join(',')),property('deployment','unverified')]
  }));
  return {$schema:'https://cyclonedx.org/schema/bom-1.6.schema.json',bomFormat:'CycloneDX',specVersion:'1.6',version:1,
    metadata:{properties:[property('generator','KryptWeave 0.20.0'),property('coverage',plan.coverage),property('unresolvedFamilyLocations',unresolved),property('scope','AST algorithm candidates only; not deployed assets'),property('note','See quantum plan for family-only evidence, exact source lines and limitations.')]},components};
}
export function formatQuantum(p){
  const rows=[`KRYPTWEAVE QUANTUM MIGRATION | ${p.coverage}`,`Files ${p.stats.files} | Public-key review matches ${p.summary.publicKeyReviewMatches} | Legacy review matches ${p.summary.legacyReviewMatches}`];
  for(const g of p.actions)rows.push(`[REVIEW ${g.priority}] ${g.family} | ${g.matches} reference(s) — ${g.guidance}`);
  if(!p.actions.length)rows.push('No recognized algorithm references; not evidence of quantum readiness.');
  rows.push(p.note);return rows.join('\n');
}
