// Source-reference graph; edges are evidence locations, never inferred runtime call paths.
import {cryptoInventory} from './sentinel.mjs';
import {readSpectreReport} from './spectre.mjs';
import {createHash} from 'node:crypto';
const id=(kind,value)=>kind+':'+createHash('sha256').update(value).digest('hex');
export function cryptoAtlas(directory,{runtimeFile}={}){
  const inventory=cryptoInventory(directory),nodes=new Map(),edges=[];
  for(const g of inventory.groups){
    for(const loc of g.locations){
      const from=id('file',loc.file);nodes.set(from,{id:from,kind:'source_file',label:loc.file});
      const candidates=loc.algorithms?.length?loc.algorithms.map(label=>({kind:'algorithm_candidate',label})):[{kind:'family_hint',label:g.family}];
      for(const {kind,label} of candidates){const to=id(kind,label);nodes.set(to,{id:to,kind,label});edges.push({from,to,relation:'heuristic_reference',line:loc.line,ruleId:g.ruleId,review:g.review});}
    }
  }
  const runtime=runtimeFile===undefined?null:{trust:'unverified_local_report',aggregate:readSpectreReport(runtimeFile),sourceBinding:false};
  return {schema:'kw-atlas-v1',scope:'static_source_reference_graph',coverage:inventory.completeWithinScanLimits?'bounded_scan':'incomplete_or_empty',nodes:[...nodes.values()],edges,runtime,stats:inventory.stats,productionVerified:false,note:'Not a call graph, deployed dependency graph or runtime correlation. Imported runtime aggregates are separate, not attributed to this source. No absence-of-use inference.'};
}
