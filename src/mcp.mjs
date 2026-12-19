import { audit, plan } from './audit.mjs';
import { rules } from './rules.mjs';
import { sentinel, cryptoInventory } from './sentinel.mjs';
import {quantumPlan} from './quantum.mjs';
import {securityCheck} from './agent-ready.mjs';
import {project} from './project.mjs';
import {contractStatus} from './contract.mjs';
import {cryptoAtlas} from './atlas.mjs';
import {evolvePlan} from './evolve.mjs';
const names = ['audit_crypto','generate_migration','list_crypto_rules','sentinel_review','crypto_inventory','quantum_migration','security_check','contract_status','crypto_atlas','evolve_plan'];
const descriptions = ['Read-only heuristic audit of configured local project.','Read-only migration recommendations for configured project; never writes files.','List static crypto audit rules.','Read-only full-project heuristic policy review; requires a project policy.','Read-only inventory of detected cryptographic algorithm families.','Read-only quantum migration review plan, not a readiness assessment.','Read-only concise policy and coverage status with prioritized findings and next steps.','Read-only contract declaration status; no target execution or verification claims.','Read-only source-reference graph; not runtime dependencies.','Read-only migration review with required evidence; no execution or changes.'];
const tools = names.map((name,i)=>({name,description:descriptions[i],inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false}}));
export function serve(directory) {
  const root=project(directory);
  let initialized=false, ready=false, pending=Buffer.alloc(0);
  function send(data) { process.stdout.write(JSON.stringify(data)+'\n'); }
  function handle(line) {
    let r;
    try { r=JSON.parse(line); } catch { send({jsonrpc:'2.0',id:null,error:{code:-32700,message:'Parse error'}}); return; }
    if (!r || typeof r!=='object' || Array.isArray(r) || r.jsonrpc!=='2.0' || typeof r.method!=='string' || ('id' in r && typeof r.id!=='string' && !Number.isSafeInteger(r.id))) { send({jsonrpc:'2.0',id:null,error:{code:-32600,message:'Invalid request'}}); return; }
    if (!('id' in r)) { if (initialized && r.method==='notifications/initialized') ready=true; return; }
    const ok=result=>send({jsonrpc:'2.0',id:r.id,result});
    const fail=(code,message)=>send({jsonrpc:'2.0',id:r.id,error:{code,message}});
    if (r.method==='initialize') {
      if (initialized || typeof r.params?.protocolVersion!=='string') return fail(-32602,'Invalid initialization');
      initialized=true;
      return ok({protocolVersion:'2025-11-25',capabilities:{tools:{}},serverInfo:{name:'kryptweave',version:'0.30.0'}});
    }
    if (r.method==='ping') return ok({});
    if (!ready) return fail(-32000,'Initialize first');
    if (r.method==='tools/list') return ok({tools});
    if (r.method!=='tools/call') return fail(-32601,'Method not found');
    const name=r.params?.name, args=r.params?.arguments??{};
    if (!names.includes(name) || !args || typeof args!=='object' || Array.isArray(args) || Object.keys(args).length) return fail(-32602,'Unknown tool or invalid arguments');
    try {
      const result=name==='list_crypto_rules'?rules.map(({pattern,...rest})=>rest):name==='audit_crypto'?audit(root):name==='sentinel_review'?sentinel(root):name==='crypto_inventory'?cryptoInventory(root):name==='quantum_migration'?quantumPlan(root):name==='security_check'?securityCheck(root):name==='contract_status'?contractStatus(root):name==='crypto_atlas'?cryptoAtlas(root):name==='evolve_plan'?evolvePlan(root):plan(audit(root));
      return ok({content:[{type:'text',text:JSON.stringify(result)}]});
    } catch { return ok({isError:true,content:[{type:'text',text:'Local operation failed.'}]}); }
  }
  process.stdin.on('data',chunk=>{
    // Bound input; stop rather than accepting oversized protocol messages.
    if (pending.length+chunk.length>1024*1024) { process.stderr.write('MCP input limit exceeded\n'); process.exit(1); }
    pending=Buffer.concat([pending,chunk]);
    let i; while ((i=pending.indexOf(10))>=0) { const line=pending.subarray(0,i); pending=pending.subarray(i+1); if (line.length) handle(line.toString('utf8')); }
  });
}
