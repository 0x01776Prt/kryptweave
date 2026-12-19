// End-to-end candidate acceptance on a new temporary project. Never uses user project data.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {captureEvidence,compareEvidence} from '../src/evidence.mjs';
import {twinVerify} from '../src/twin.mjs';
import {sovereignGate,sovereignDemo} from '../src/sovereign.mjs';
import {contractClaims} from '../src/contract.mjs';
import {initProject} from '../src/project.mjs';
if(process.argv.length!==2)throw Error('Run without arguments. Only the bundled synthetic project is used.');
const temp=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'kw-sovereign-demo-'))),root=path.join(temp,'project');
try{
 fs.mkdirSync(root,{mode:0o700});
 const source=fs.readFileSync(new URL('../src/veritas-demo-app.mjs',import.meta.url),'utf8').replace("import {isDemoAuthRejection} from './contract-demo.mjs';","const isDemoAuthRejection=e=>e instanceof Error&&(e.code==='ERR_OSSL_BAD_DECRYPT'||(e.code===undefined&&e.message==='Unsupported state or unable to authenticate data'));");
 const app=path.join(root,'app.mjs'),adapter='adapter.mjs';fs.writeFileSync(app,source);fs.writeFileSync(path.join(root,adapter),"export {handle} from './app.mjs';\n");fs.writeFileSync(path.join(root,'kryptweave.contract.json'),JSON.stringify({schema:'kw-contract-v1',claims:contractClaims.slice(0,4)}));initProject(root,{apply:true});
 function git(...args){const env={...Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.toUpperCase().startsWith('GIT_'))),GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:process.platform==='win32'?'NUL':'/dev/null'};const r=spawnSync('git',['-c','core.hooksPath=/dev/null','-c','commit.gpgsign=false',...args],{cwd:root,env,encoding:'utf8',timeout:10000});if(r.status!==0||r.error)throw Error('Synthetic Git operation failed.');}
 git('init','-q');git('config','user.name','Synthetic Sovereign Demo');git('config','user.email','demo@example.invalid');git('add','.');git('commit','-qm','baseline');
 const base=path.join(temp,'baseline.json'),candidate=path.join(temp,'candidate.json');
 const baseline=captureEvidence(root,{adapter,allowExec:true,output:base}),baselineGate=sovereignGate(root,base,base),twin=twinVerify(root,{adapter,allowExec:true});
 const changed=source.replace("const context=variant==='context'?'fixed':args.context;","const context='fixed'; // deliberate synthetic regression");if(changed===source)throw Error('Synthetic source mutation did not match.');
 fs.writeFileSync(app,changed);git('add','app.mjs');git('commit','-qm','deliberate regression');
 const current=captureEvidence(root,{adapter,allowExec:true,output:candidate}),diff=compareEvidence(base,candidate),blocked=sovereignGate(root,base,candidate);
 const controls=sovereignDemo();
 const gate=baseline.body.gate&&baselineGate.gate&&twin.gate&&!current.body.gate&&diff.comparable&&diff.regressions.includes('wrong_context_rejection')&&!blocked.gate&&controls.gate;
 console.log(JSON.stringify({schema:'kw-sovereign-acceptance-v1',baselineGate:baselineGate.gate,twin:{gate:twin.gate,sourceStable:twin.sourceStable,twinStable:twin.twinStable},candidateGate:current.body.gate,regressions:diff.regressions,comparisonGate:diff.gate,combinedGate:blocked.gate,controls,gate,productionVerified:false},null,2));
 if(!gate)process.exitCode=2;
}finally{fs.rmSync(temp,{recursive:true,force:true});}
