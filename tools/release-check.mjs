// Fail closed; no installation, network audit or publication is performed.
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import {pqStatus} from '../src/pq.mjs';
const root=fileURLToPath(new URL('..',import.meta.url)),node=process.execPath;
const py=process.env.KW_PYTHON || 'python3';
if(!pqStatus().available){console.error('[BLOCKED] Native post-quantum provider required; use supported Node 24+.');process.exit(2);}
const steps=[
 ['Node all tests',node,['--test','--test-concurrency=2'],root],
 ['Sovereign acceptance',node,['tools/sovereign-demo.mjs'],root],
 ['PQ demo',node,['examples/pq-demo.mjs'],root],
 ['Vault demo',node,['examples/vault-demo.mjs'],root],
 ['AutoFix demo',node,['examples/autofix-demo.mjs'],root],
 ['Python SDK',py,['-m','unittest','discover','-s','sdk/python/tests','-v'],root],
 ['Python scanner',py,['-m','unittest','discover','-s','tools','-p','test_*.py'],root],
 ['Go symmetric tests','go',['test','./...'],path.join(root,'sdk/go')],
 ['Go symmetric vet','go',['vet','./...'],path.join(root,'sdk/go')],
 ['Go research tests','go',['test','./...'],root],
 ['Go research vet','go',['vet','./...'],root],
 ['Go bounded fuzz run','go',['test','-run=^$','-fuzz=FuzzOpen','-fuzztime=10s','-parallel=2','.'],root],
 ['Cross-language interop',py,['tools/interop.py'],root],
 ['Generated integration adapters',py,['tools/integration-smoke.py'],root],
 ['Package inventory',node,['tools/package-check.mjs'],root]
];
let failures=0;
for(const [label,cmd,args,cwd] of steps){
  const r=spawnSync(cmd,args,{cwd,stdio:'inherit',timeout:300000,env:{...process.env,KW_NODE:node}});
  const ok=r.status===0&&!r.error; if(!ok)failures++;
  console.log(`[${ok?'PASS':'FAIL'}] ${label}`);
}
console.log(`Release regression gate: ${steps.length-failures}/${steps.length} groups passed. Not an independent security certification.`);
process.exitCode=failures?2:0;
