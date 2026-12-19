// Creates a new synthetic Git project and two local receipts, never touches a real application.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {captureEvidence,compareEvidence,evidenceStatus} from '../src/evidence.mjs';
import {contractClaims} from '../src/contract.mjs';
if(process.argv.length!==2)throw Error('Run without arguments; creates a new synthetic temporary directory.');
const output=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'kw-evidence-demo-'))),root=path.join(output,'project');
fs.mkdirSync(root,{mode:0o700});
function git(...args){const r=spawnSync('git',['-c','core.hooksPath=/dev/null','-c','commit.gpgsign=false',...args],{cwd:root,encoding:'utf8',timeout:10000});if(r.error||r.status!==0)throw Error('Synthetic Git operation failed.');}
const example=fs.readFileSync(fileURLToPath(new URL('../src/veritas-demo-app.mjs',import.meta.url)),'utf8');
// Keep this fixture independent of the KryptWeave crypto SDK and local to the snapshot.
const application=example.replace("import {isDemoAuthRejection} from './contract-demo.mjs';", "const isDemoAuthRejection=e=>e instanceof Error&&(e.code==='ERR_OSSL_BAD_DECRYPT'||(e.code===undefined&&e.message==='Unsupported state or unable to authenticate data'));");
const source=path.join(root,'application.mjs'),adapter='adapter.mjs';
fs.writeFileSync(source,application);fs.writeFileSync(path.join(root,adapter),"export {handle} from './application.mjs';\n");
fs.writeFileSync(path.join(root,'kryptweave.contract.json'),JSON.stringify({schema:'kw-contract-v1',claims:contractClaims.slice(0,4)},null,2)+'\n');
git('init','-q');git('config','user.name','KryptWeave Synthetic Demo');git('config','user.email','demo@example.invalid');git('add','.');git('commit','-qm','synthetic baseline');
const before=path.join(output,'baseline.json'),after=path.join(output,'candidate.json');
const a=captureEvidence(root,{adapter,allowExec:true,output:before});
if(!a.body.gate)throw Error('Baseline did not pass; demo blocked.');
const changed=application.replace("const context=variant==='context'?'fixed':args.context;","const context='fixed'; // deliberate synthetic regression");
if(changed===application)throw Error('Demo mutation no longer matches fixture.');
fs.writeFileSync(source,changed);const stale=evidenceStatus(root,before);git('add','application.mjs');git('commit','-qm','synthetic context regression');
const b=captureEvidence(root,{adapter,allowExec:true,output:after}),diff=compareEvidence(before,after);
console.log(JSON.stringify({output,baseline:a.body.gate,candidate:b.body.gate,baselineStale:!stale.sourceAndEngineMatch,diff},null,2));
if(!diff.comparable||diff.gate||!diff.regressions.includes('wrong_context_rejection')||stale.gate)process.exitCode=1;
