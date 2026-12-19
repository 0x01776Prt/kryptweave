import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {createInterface} from 'node:readline/promises';
import {audit, gate, plan} from './audit.mjs';
import {preview, apply, rollback} from './autofix.mjs';
import {pqStatus} from './pq.mjs';
import {lab} from './lab.mjs';
import {project, initProject, protect, ciConfig, profiles} from './project.mjs';
export {project} from './project.mjs';
export const root = fileURLToPath(new URL('..', import.meta.url));
const cli = fileURLToPath(new URL('../bin/kryptweave.mjs',import.meta.url));
export function mcpConfig(dir) {return {mcpServers:{kryptweave:{command:process.execPath,args:[cli,'mcp',project(dir)]}}};}
export function doctor(){return {version:'0.30.0',node:process.version,openssl:process.versions.openssl,platform:process.platform,arch:process.arch,pq:pqStatus(),interface:'terminal-only',experimental:true};}
export function writeReport(file,report){fs.writeFileSync(file,JSON.stringify(report,null,2)+'\n',{flag:'wx',mode:0o600});}
const json=x=>JSON.stringify(x,null,2);
export function review(dir){const report=audit(project(dir));return {report,gate:gate(report),plan:plan(report),pq:pqStatus()};}
export function formatProtection(result){
  const r=result.report, c=r.counts;
  const rows=[`SECURITY REVIEW | ${result.gate?'PASS':'REVIEW REQUIRED'}`,`Files ${r.stats.files} | High ${c.high} | Medium ${c.medium} | Info ${c.info}`,`AST ${r.stats.astFiles} | Parse errors ${r.stats.parseErrors} | Incomplete ${r.stats.truncated?'YES':'NO'}`,`Frameworks: ${r.project.frameworks.join(', ')||'unknown'}`];
  if(result.checks)rows.push(`Scan gate: ${result.checks.scanGate?'PASS':'FAIL'} | Coverage gate: ${result.checks.coverageGate?'PASS':'FAIL'} | Runtime gate: ${result.checks.runtimeGate?'PASS':'FAIL'}`);
  for(const f of r.findings.slice(0,30))rows.push(`[${f.severity.toUpperCase()}] ${f.id} ${json(f.file)}:${f.line} — ${f.title}\n  ${f.guidance}`);
  if(r.findings.length>30)rows.push(`${r.findings.length-30} more findings; export the complete JSON report.`);
  rows.push('Heuristic findings only. No source changes or security certification.');return rows.join('\n');
}
function formatIntegration(p){
  const rows=[`INTEGRATION | ${p.mode.toUpperCase()}`,`Stack: ${p.stack} | Framework hints: ${p.frameworkHints.join(', ')||'unknown'}`,`Source scan: ${p.scan.files} files | High ${p.scan.counts.high} | Medium ${p.scan.counts.medium} | Gate ${p.scan.gate?'PASS':'REVIEW'}`,`Policy: ${p.policy} | Candidate fields: ${p.candidates.length}${p.fieldLimit?' (limited)':''}`];
  for(const c of p.candidates.slice(0,25))rows.push(`  ${json(c.file)}:${c.line} ${c.model}.${c.field} | ${c.category}`);
  if(p.candidates.length>25)rows.push('  More candidates in integration-plan.json after creation or CLI JSON preview.');
  for(const [file,status] of Object.entries(p.inputs))if(['refused','invalid'].includes(status))rows.push(`  Metadata ${file}: ${status}`);
  rows.push(`Output: ${json(p.output)}`,`Files: ${p.files.map(f=>f.file).join(', ')}`,`Preview ID: ${p.id}`,p.note);
  return rows.join('\n');
}
function runFile(file,args=[],env={}){if(!fs.existsSync(path.join(root,file))||!fs.existsSync(path.join(root,'test')))throw Error('Source checkout required for regression suites.');const r=spawnSync(process.execPath,[path.join(root,file),...args],{cwd:root,env:{...process.env,...env},stdio:'inherit',timeout:300000});if(r.error||r.status!==0)throw Error(`Command failed (${r.status??'runtime error'}).`);}
export async function terminal(directory='.',{ask,print=console.log}={}){
  let rl;
  if(!ask){if(!process.stdin.isTTY||!process.stdout.isTTY)throw Error('Interactive terminal required; use explicit CLI commands in CI.');rl=createInterface({input:process.stdin,output:process.stdout});ask=q=>rl.question(q);}
  const color=process.stdout.isTTY&&!process.env.NO_COLOR;
  const accent=s=>color?`\x1b[32m${s}\x1b[0m`:s;
  let dir;
  try{
    dir=project(directory);
    for(;;){
      print(`\n${accent('K R Y P T W E A V E  /  0.30.0')}\nTERMINAL WORKSPACE  •  EXPERIMENTAL\nProject: ${json(dir)}\nNative PQ: ${pqStatus().available?'READY':'UNAVAILABLE'}\n\n  1  Select project\n  2  Audit + migration + security gate\n  3  Quantum inventory & runtime\n  4  AutoFix preview / approved apply\n  5  Rollback by preview ID\n  6  Crypto lab (synthetic)\n  7  Vault lab (synthetic)\n  8  Benchmark lab\n  9  Export JSON report\n 10  MCP configuration\n 11  Node test suite\n 12  Full release verification\n 13  Runtime doctor\n 14  Project setup / create policy\n 15  Protect / check project policy\n 16  CI integration\n 17  Continuous protection (watch)\n 18  Compare algorithms\n 19  AI integration wizard\n 20  Install user-local command\n 21  Remove user-local command\n 22  Application integration wizard\n 23  Verify release artifact\n 24  Sentinel / policy review\n 25  Export SARIF report\n 26  Cryptographic inventory\n 27  Autopilot / staged onboarding\n 28  Quantum migration plan\n 29  Export candidate CBOM\n 30  Persistent vault storage guide\n 31  Runtime crypto policy guide\n 32  Quick security check\n 33  Agent setup / MCP probe\n 34  Sovereign read-only review\n  0  Exit`);
      const choice=(await ask('Select [0-34]: ')).trim();
      try{
        switch(choice){
          case '0':return;
          case '1':{const p=project(await ask('Absolute or relative project directory: '));dir=p;break;}
          case '2':{const r=review(dir);print(formatProtection(r));break;}
          case '3':{const r=audit(dir);print(json({runtime:pqStatus(),inventory:r.findings.filter(f=>['KW006','KW007','KW008','KW011'].includes(f.id)),incomplete:r.stats.truncated,note:'Inventory only; no readiness certification.'}));break;}
          case '4':{
            const file=await ask('Relative source file: '),p=preview(dir,file);print(json(p));
            if(p.edits.length && (await ask('Apply this exact TLS preview? Type APPLY TLS FIX (otherwise cancel): '))==='APPLY TLS FIX'){
              print(json(apply(dir,file,p.id)));print(json({gate:gate(audit(dir)),note:'Run application tests before deployment.'}));
            }else print('No change applied.');break;
          }
          case '5':{const file=await ask('Relative source file: '),id=await ask('Original preview ID: ');if((await ask('This restores unsafe TLS. Type RESTORE UNSAFE TLS to proceed: '))==='RESTORE UNSAFE TLS'){print(json(rollback(dir,file,id)));}else print('No change applied.');break;}
          case '6':{const k=await ask('Lab [symmetric/password/pq]: ');if(!['symmetric','password','pq'].includes(k))throw Error('Unknown lab');print(json(await lab(k)));break;}
          case '7':print(json(await lab('vault')));break;
          case '8':print(json(await lab('bench')));break;
          case '9':{const file=await ask('New report filename (will never overwrite): ');if(!file)throw Error('Filename required');writeReport(file,review(dir));print('Report saved. Review sensitive filenames before sharing.');break;}
          case '10':print(json(mcpConfig(dir)));break;
          case '11':runFile('tools/node-check.mjs');break;
          case '12':{const py=path.join(root,'.venv-kw',process.platform==='win32'?'Scripts/python.exe':'bin/python');runFile('tools/release-check.mjs',[],{KW_PYTHON:process.env.KW_PYTHON||(fs.existsSync(py)?py:'python3')});break;}
          case '13':print(json(doctor()));break;
          case '14':{const profile=(await ask('Policy [standard/strict/pq] (Enter = standard): ')).trim()||'standard';if(!profiles.includes(profile))throw Error('Unknown policy profile');const p=initProject(dir,{profile});print(json(p));if(p.exists){print('Policy already exists. No change applied.');break;}if((await ask('Create this policy? Type CREATE POLICY: '))==='CREATE POLICY'){print(json(initProject(dir,{profile,apply:true})));const r=protect(dir);print(formatProtection(r));}else print('No change applied.');break;}
          case '15':print(formatProtection(protect(dir)));break;
          case '16':print(json(ciConfig(dir)));break;
          case '17':{
            const {readPolicy}=await import('./project.mjs');readPolicy(dir);
            const raw=(await ask('Scan interval in seconds [3]: ')).trim()||'3';
            if(!/^[1-9][0-9]{0,3}$/.test(raw)||Number(raw)>3600)throw Error('Interval must be 1–3600 seconds.');
            const count=(await ask('Cycles [0 = until Ctrl+C]: ')).trim()||'0';
            if(!/^(0|[1-9][0-9]{0,4})$/.test(count)||Number(count)>10000)throw Error('Cycles must be 0–10000.');
            print('Read-only periodic scans. Ctrl+C returns to menu. No background service.');
            const {interruptibleWatch,formatWatch}=await import('./watch.mjs');
            const result=await interruptibleWatch(dir,{interval:Number(raw),cycles:Number(count),emit:e=>print(formatWatch(e))},rl);
            print(`Watch ended after ${result.cycles} scan(s). Last gate exit: ${result.exitCode}.`);break;
          }
          case '18':{const {compare,formatCompare}=await import('./compare.mjs');print(formatCompare(compare()));break;}
          case '19':{const {aiConfig}=await import('./ai.mjs');print(json(aiConfig(dir)));break;}
          case '20':case '21':{const {launcher}=await import('./launcher.mjs');const action=choice==='20'?'install':'uninstall',phrase=choice==='20'?'INSTALL COMMAND':'REMOVE COMMAND';print(json(launcher(action)));if((await ask(`Type ${phrase} to continue: `))===phrase)print(json(launcher(action,{apply:true})));else print('No change applied.');break;}


          case '22':{
            const {integration}=await import('./integration.mjs');
            const stack=(await ask('Stack [auto/node/python/both] (Enter = auto): ')).trim()||'auto';
            const p=integration(dir,{stack});print(formatIntegration(p));
            if(p.exists||p.stack==='none'){print('No bundle created. Review existing bundle or select a supported stack.');break;}
            if((await ask('Create these helper files only? Type CREATE INTEGRATION: '))==='CREATE INTEGRATION')print(formatIntegration(integration(dir,{stack,apply:true,expect:p.id})));else print('No change applied.');break;
          }
          case '23':{
            const {verifyArtifact}=await import('./release.mjs');
            const file=await ask('Artifact file path: '),manifest=await ask('Manifest JSON path: ');
            const publicKey=(await ask('Independently trusted public PEM (Enter = checksum only): ')).trim();
            const signature=publicKey?await ask('Detached signature file: '):undefined;
            print(json(verifyArtifact(file,manifest,{publicKey:publicKey||undefined,signature})));break;
          }
          case '24':{const {sentinel,formatSentinel}=await import('./sentinel.mjs');const base=(await ask('Optional full Git base commit ID (Enter = no Git hints): ')).trim();print(formatSentinel(sentinel(dir,{base:base||undefined})));break;}
          case '25':{const {sentinel,toSarif,writeSentinelReport}=await import('./sentinel.mjs');const file=(await ask('New SARIF filename (will never overwrite): ')).trim();const result=sentinel(dir);writeSentinelReport(file,toSarif(result));print(`SARIF saved | Policy ${result.gate?'PASS':'FAIL'}. Review filenames before sharing.`);break;}
          case '26':{const {cryptoInventory}=await import('./sentinel.mjs');print(json(cryptoInventory(dir)));break;}
          case '27':{
            const {autopilot,formatAutopilot}=await import('./autopilot.mjs');
            const stack=(await ask('Stack [auto/node/python/both] (Enter = auto): ')).trim()||'auto';
            const profile=(await ask('Policy [standard/strict/pq] (Enter = standard): ')).trim()||'standard';
            const p=autopilot(dir,{stack,profile});print(formatAutopilot(p));
            const stage=(await ask('Stage [policy/integration] (Enter = cancel): ')).trim();
            if(!stage){print('No change applied.');break;}
            if(!p.stages.some(s=>s.id===stage&&s.status==='available'))throw Error('Stage unavailable.');
            if((await ask(`Type APPLY ${stage.toUpperCase()} to proceed: `))===`APPLY ${stage.toUpperCase()}`)print(json(autopilot(dir,{stack,profile,stage,expect:p.id})));else print('No change applied.');break;
          }
          case '28':{const {quantumPlan,formatQuantum}=await import('./quantum.mjs');print(formatQuantum(quantumPlan(dir)));break;}
          case '29':{const {quantumPlan,cryptoBom}=await import('./quantum.mjs');const {writeSentinelReport}=await import('./sentinel.mjs');const file=(await ask('New CBOM filename (will never overwrite): ')).trim();const p=quantumPlan(dir);writeSentinelReport(file,cryptoBom(p));print(`Candidate CBOM saved | ${p.coverage}. Review filenames and unresolved family evidence before sharing.`);break;}
          case '32':{const {securityCheck,formatSecurityCheck}=await import('./agent-ready.mjs');print(formatSecurityCheck(securityCheck(dir)));break;}
          case '34':{const {sovereignReview}=await import('./sovereign.mjs');print(json(sovereignReview(dir)));break;}
          case '33':{const {agentSetup}=await import('./agent-ready.mjs');print(json(agentSetup(dir)));break;}
          case '31':print('Runtime crypto policy: exit the menu and use kryptweave firewall-policy --allow=seal,open --context-root=tenant/demo. Explicit SDK wrapper only; no global interception. See docs/FIREWALL.md.');break;
          case '30':print('Persistent vault snapshots: exit the menu and use kryptweave vault-store with --password-stdin. See docs/VAULT-STORE.md. No passphrase is requested in this menu.');break;
          default:print('Choose a listed option. To run shell commands, enter 0 first or open a new terminal tab.');
        }
      }catch(e){print('Operation refused or failed: '+json(String(e.message)));}
    }
  }finally{rl?.close();}
}
