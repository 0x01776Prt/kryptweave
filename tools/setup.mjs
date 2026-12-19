import {spawnSync} from 'node:child_process';
import {createInterface} from 'node:readline/promises';
import {fileURLToPath} from 'node:url';
import fs from 'node:fs';
import path from 'node:path';
import {pqStatus} from '../src/pq.mjs';
const root=fileURLToPath(new URL('..',import.meta.url));
const node=process.execPath, win=process.platform==='win32', npm=win?'npm.cmd':'npm';
const profiles=['core','full','python','go'];
const args=process.argv.slice(2);
const options=new Set(args);
function run(cmd,args,cwd=root,env={}){const r=spawnSync(cmd,args,{cwd,stdio:'inherit',timeout:600000,env:{...process.env,...env}});if(r.error||r.status!==0)throw Error(`${path.basename(cmd)} failed (exit ${r.status??'unavailable'}).`);}
function probe(cmd,args){const r=spawnSync(cmd,args,{cwd:root,encoding:'utf8',timeout:120000});return r.status===0?r.stdout.trim():'';}
function python(){const brewPrefix=process.platform==='darwin'?probe('brew',['--prefix','python@3.13']):'';const candidates=[process.env.KW_PYTHON,brewPrefix?path.join(brewPrefix,'bin/python3.13'):null,'python3.13','python3.12','python3.11','python3.10','python3','python'];for(const c of candidates.filter(Boolean)){if(probe(c,['-c','import sys; assert sys.version_info >= (3,10); print(sys.executable)']))return c;}return null;}
const tty=process.stdin.isTTY&&process.stdout.isTTY;
let rl;
try{
 if(args.includes('--help')){console.log('bash install.sh [--profile=core|full|python|go --yes] [--no-menu] [--dry-run]\nCore: Node SDK + tests. Full: native PQ, Python, Go and release verification. Python/Go: Core + selected SDK.');process.exit(0);}
 if(args.some(a=>!/^--profile=(core|full|python|go)$/.test(a)&&!['--yes','--no-menu','--dry-run'].includes(a))||new Set(args.map(a=>a.split('=')[0])).size!==args.length)throw Error('Invalid setup flags; use --help.');
 if(Number(process.versions.node.split('.')[0])<22)throw Error('Node >=22 required.');
 let profile=args.find(a=>a.startsWith('--profile='))?.slice(10);
 console.log('\nK R Y P T W E A V E  /  0.30.0\nTERMINAL INSTALLER  •  EXPERIMENTAL\n');
 console.log(`Node ${process.version} | ${process.platform}/${process.arch} | PQ ${pqStatus().available?'READY':'UNAVAILABLE'}`);
 if(!profile){if(!tty)throw Error('Use --profile=core|full|python|go --yes in non-interactive mode.');rl=createInterface({input:process.stdin,output:process.stdout});console.log('\n  1  Core — Node, CLI, audit, crypto, MCP, terminal\n  2  Full — Core + native PQ + Python + Go + interop + release gate\n  3  Core + Python SDK\n  4  Core + Go SDK\n  0  Exit');const answer=(await rl.question('Select [0-4]: ')).trim();if(answer==='0'){rl.close();process.exit(0);}profile=profiles[Number(answer)-1];if(!profile)throw Error('Invalid selection.');}
 const wantPy=profile==='python'||profile==='full',wantGo=profile==='go'||profile==='full';
 console.log(`\nProfile: ${profile}\nActions: npm ci (scripts disabled), Node tests${wantPy?', isolated Python SDK + tests':''}${wantGo?', Go SDK + tests':''}${profile==='full'?', full release gate':''}.\nDependencies may be downloaded from configured registries. No sudo, no global package installation, no target project changes.`);
 if(options.has('--dry-run')){console.log('[PLAN ONLY] Nothing installed.');rl?.close();process.exit(0);}
 if(!options.has('--yes')){if(!tty)throw Error('Non-interactive setup requires --yes.');rl??=createInterface({input:process.stdin,output:process.stdout});if(!/^y$/i.test((await rl.question('Continue? [y/N]: ')).trim())){rl.close();process.exit(0);}}
 rl?.close();rl=undefined;
 if(profile==='full'&&!pqStatus().available){
   if(!tty||process.platform!=='darwin'||!probe('brew',['--version']))throw Error('Full profile requires native ML-KEM and ML-DSA; install Node 24+ or choose Core.');
   rl=createInterface({input:process.stdin,output:process.stdout});const yes=await rl.question('Native PQ unavailable. Install Node 24 via Homebrew and continue? [y/N]: ');rl.close();rl=undefined;
   if(!/^y$/i.test(yes.trim()))throw Error('Full profile blocked; choose Core or install a PQ-capable runtime.');
   run('brew',['install','node@24']);const prefix=probe('brew',['--prefix','node@24']);if(!prefix)throw Error('Node 24 prefix unavailable.');
   const next=path.join(prefix,'bin','node'), env={PATH:path.join(prefix,'bin')+path.delimiter+process.env.PATH};
   const check=spawnSync(next,['--input-type=module','-e',"import {pqStatus} from './src/pq.mjs'; process.exit(pqStatus().available?0:2)"],{cwd:root,env:{...process.env,...env},timeout:20000});
   if(check.status!==0)throw Error('Installed Node 24 does not expose required PQ algorithms.');
   run(next,['tools/setup.mjs','--profile=full','--yes',...(options.has('--no-menu')?['--no-menu']:[])],root,env);process.exit(0);
 }

 let py=wantPy?python():null;
 // Homebrew installs only on a separately approved interactive prompt.
 const missing=[];if(wantPy&&!py)missing.push('python@3.13');if(wantGo&&!probe('go',['version']))missing.push('go');
 if(missing.length){
   if(!tty||process.platform!=='darwin'||!probe('brew',['--version']))throw Error(`Missing runtimes: ${missing.join(', ')}. Install with your trusted package manager and rerun.`);
   rl=createInterface({input:process.stdin,output:process.stdout});const yes=await rl.question(`Install ${missing.join(', ')} via Homebrew? [y/N]: `);rl.close();rl=undefined;if(!/^y$/i.test(yes.trim()))throw Error('Missing runtimes; setup stopped.');
   run('brew',['install',...missing]);if(wantPy&&!py){const prefix=probe('brew',['--prefix','python@3.13']);py=prefix?path.join(prefix,'bin/python3.13'):python();}if(wantPy&&!py||wantGo&&!probe('go',['version']))throw Error('Runtime still unavailable; reopen terminal and rerun.');
 }
 console.log('\n[1/4] Install Node dependencies');run(npm,['ci','--ignore-scripts','--no-audit','--no-fund']);
 console.log('\n[2/4] Node regression tests'+(profile==='full'?' — deferred to full gate':''));if(profile!=='full')run(node,['--test','--test-concurrency=2']);
 let vpy;
 if(wantPy){console.log('\n[3/4] Python SDK');const venv=path.join(root,'.venv-kw');vpy=path.join(venv,win?'Scripts/python.exe':'bin/python');if(!fs.existsSync(venv))run(py,['-m','venv',venv]);if(!probe(vpy,['-c','import sys; assert sys.version_info >= (3,10); print("OK")']))throw Error('Existing .venv-kw is invalid; rename it manually before retrying.');
 run(vpy,['-m','pip','install','./sdk/python']);if(profile!=='full')run(vpy,['-m','unittest','discover','-s','sdk/python/tests','-v']);}
 else console.log('\n[3/4] Python — not selected');
 if(wantGo){console.log('\n[4/4] Go SDK');if(profile!=='full'){run('go',['test','./...'],path.join(root,'sdk/go'));run('go',['vet','./...'],path.join(root,'sdk/go'));run('go',['test','./...']);run('go',['vet','./...']);}}else console.log('\n[4/4] Go — not selected');
 if(profile==='full'){console.log('\n[FULL] Release verification');run(node,['tools/release-check.mjs'],root,{KW_PYTHON:vpy});}
 console.log(`\n[PASS] ${profile} profile installed and selected checks passed. ${pqStatus().available?'Native PQ ready.':'Native PQ unavailable; PQ tests may be skipped.'}\nLaunch: ${JSON.stringify(path.join(root,'kryptweave'))} menu\nExperimental — not a security certification.\nEnter 0 to exit the workspace before running shell commands.`);
 if(tty&&!options.has('--no-menu'))run(node,['bin/kryptweave.mjs','menu','fixtures/demo']);
}catch(e){console.error('[BLOCKED] '+e.message);process.exitCode=2;}finally{rl?.close();}
