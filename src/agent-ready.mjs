import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { audit, gate } from './audit.mjs';
import { project, initProject, readPolicy } from './project.mjs';
import { pqStatus } from './pq.mjs';

const cli = fileURLToPath(new URL('../bin/kryptweave.mjs', import.meta.url));
const priorities = { high: 0, medium: 1, info: 2 };
const toolNames = ['audit_crypto', 'generate_migration', 'list_crypto_rules', 'sentinel_review', 'crypto_inventory', 'quantum_migration', 'security_check', 'contract_status', 'crypto_atlas', 'evolve_plan'];

// One bounded source scan, with no implicit policy creation or project execution.
export function securityCheck(directory) {
  const root = project(directory);
  const existing = initProject(root);
  let policy = null, policyState = existing.exists ? 'invalid' : 'missing';
  if (existing.exists) {
    try { policy = readPolicy(root); policyState = 'valid'; } catch { /* fail closed */ }
  }
  const report = audit(root);
  const nativePQ = pqStatus().available;
  const coverage = report.stats.files > 0 && !report.stats.truncated;
  const threshold = policy?.failOn ?? 'high';
  const findingsGate = gate(report, threshold);
  const thresholdFinding = report.findings.some(f=>priorities[f.severity]<=priorities[threshold]);
  const runtimeGate = policy ? !policy.requireNativePQ || nativePQ : null;
  const blockers = [];
  if (!coverage) blockers.push('scan_incomplete_or_empty');
  if (policyState !== 'valid') blockers.push(`policy_${policyState}`);
  if (!findingsGate && thresholdFinding) blockers.push('findings_at_policy_threshold');
  if (runtimeGate === false) blockers.push('native_pq_unavailable');
  const sorted = [...report.findings].sort((a,b)=>priorities[a.severity]-priorities[b.severity] || a.file.localeCompare(b.file,'en') || a.line-b.line);
  const next = [];
  if (!coverage) next.push({action:'review_scan_coverage',command:['audit','.', '--json'],approvalRequired:false});
  if (policyState === 'missing') next.push({action:'preview_project_policy',command:['init','.'],approvalRequired:false});
  if (policyState === 'invalid') next.push({action:'review_existing_policy_manually',approvalRequired:true});
  if (sorted.some(f=>f.severity==='high'||f.severity==='medium')) next.push({action:'review_findings_before_changes',command:['audit','.', '--json'],approvalRequired:false});
  if (runtimeGate === false) next.push({action:'verify_local_runtime',command:['pq-status'],approvalRequired:false});
  next.push({action:'preview_application_integration',command:['autopilot','.', '--json'],approvalRequired:false});
  next.push({action:'run_application_tests_separately',approvalRequired:true});
  return {schema:'kw-security-check-v1',status:blockers.length?'REVIEW_REQUIRED':'POLICY_GATE_PASSED',policy:{state:policyState,threshold:policy?.failOn??null},coverage,files:report.stats.files,counts:report.counts,nativePQ,blockers,findings:sorted.slice(0,20).map(({id,severity,file,line,title,guidance})=>({id,severity,file,line,title,guidance})),remainingFindings:Math.max(0,sorted.length-20),next,note:'Read-only bounded heuristic scan. Policy pass is not proof of security. Review all findings and excluded paths; no source, keys or data are changed.'};
}
export function formatSecurityCheck(r) {
  return [`KRYPTWEAVE CHECK | ${r.status}`,`Files ${r.files} | High ${r.counts.high} | Medium ${r.counts.medium} | Info ${r.counts.info}`,`Coverage: ${r.coverage?'within limits':'incomplete or empty'} | Policy: ${r.policy.state} | Native PQ: ${r.nativePQ?'READY':'UNAVAILABLE'}`,`Blockers: ${r.blockers.join(', ')||'none at configured threshold'}`,...r.findings.map(f=>`[${f.severity.toUpperCase()}] ${f.id} ${JSON.stringify(f.file)}:${f.line} — ${f.title}\n  ${f.guidance}`),`Additional findings: ${r.remainingFindings}`,'Next steps (from project root):',...r.next.map(n=>`  ${n.action}${n.command?' — kryptweave '+n.command.join(' '):''}`),r.note].join('\n');
}

// Probe the installed, trusted local executable with actual JSON-RPC messages.
// No host configuration files are read or changed; no target source is read by this probe.
export function agentSetup(directory) {
  const root = project(directory);
  const args = [cli,'mcp',root];
  const messages = [
    {id:1,method:'initialize',params:{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'kryptweave-local-probe',version:'1.0'}}},
    {method:'notifications/initialized'}, {id:2,method:'tools/list'},
    {id:3,method:'tools/call',params:{name:'list_crypto_rules',arguments:{}}}
  ].map(m=>JSON.stringify({jsonrpc:'2.0',...m})).join('\n')+'\n';
  const run = spawnSync(process.execPath,args,{input:messages,encoding:'utf8',timeout:15000,maxBuffer:1024*1024,windowsHide:true});
  let replies;
  try { if (run.error||run.status!==0) throw Error(); replies=run.stdout.trim().split('\n').map(JSON.parse); } catch { throw Error('Local MCP probe failed; verify trusted checkout and installed dependencies.'); }
  const tools=replies[1]?.result?.tools;
  const valid=replies.length===3&&replies.every((r,i)=>r.jsonrpc==='2.0'&&r.id===i+1&&!r.error)&&replies[0]?.result?.protocolVersion==='2025-11-25'&&Array.isArray(tools)&&tools.length===toolNames.length&&toolNames.every(name=>tools.some(t=>t.name===name&&t.annotations?.readOnlyHint===true))&&!replies[2]?.result?.isError;
  if (!valid) throw Error('Local MCP protocol or tool discovery probe failed.');
  let rules;try{rules=JSON.parse(replies[2].result.content[0].text);}catch{throw Error('Local MCP rule response invalid.');}
  if(!Array.isArray(rules)||!rules.length)throw Error('Local MCP rule response empty.');
  const config={mcpServers:{kryptweave:{command:process.execPath,args}}};
  const claude=['claude','mcp','add','--transport','stdio','--scope','local','kryptweave','--',process.execPath,...args];
  // POSIX quoting protects spaces, single quotes and shell metacharacters. Windows users use argv/config.
  const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
  const posixCommand=process.platform==='win32'?null:`cd ${quote(root)} && ${claude.map(quote).join(' ')}`;
  return {schema:'kw-agent-setup-v1',project:root,probe:{status:'PASS',protocol:'2025-11-25',tools:tools.map(t=>t.name),ruleCount:rules.length},config,claude:{argv:claude,posixCommand,verifyArgv:['claude','mcp','list'],removeArgv:['claude','mcp','remove','--scope','local','kryptweave']},prompt:'Use security_check on the configured project before changing crypto code. Use contract_status to distinguish declared requirements from verified behavior. Use crypto_atlas and evolve_plan for read-only review. Explain blockers and findings, propose a minimal plan, ask before edits or trusted synthetic adapter execution, and compare current evidence against an approved baseline. Never weaken policy or expose secrets to make a check pass.',note:'Probe tests KryptWeave locally, not a connected Claude or ChatGPT client. Review and run registration yourself. Do not copy project-specific absolute paths into shared config. MCP findings can expose sensitive path names to your assistant; authorize that separately.'};
}
