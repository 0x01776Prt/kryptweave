// Dry-run inventory of npm's actual packing rules. No publication.
import {spawnSync} from 'node:child_process';import fs from 'node:fs';import {fileURLToPath} from 'node:url';import path from 'node:path';
const root=fileURLToPath(new URL('..',import.meta.url));
try{
 const meta=JSON.parse(fs.readFileSync(path.join(root,'package.json'),'utf8'));
 const npm=process.platform==='win32'?'npm.cmd':'npm';
 const result=spawnSync(npm,['pack','--dry-run','--ignore-scripts','--json'],{cwd:root,encoding:'utf8',timeout:60000,maxBuffer:4*1024*1024});
 if(result.error||result.status!==0)throw Error('npm pack dry-run failed.');
 const [p]=JSON.parse(result.stdout);if(p.name!==meta.name||p.version!==meta.version)throw Error('Package identity mismatch.');
 const files=p.files.map(f=>f.path),required=['LICENSE','README.md','SECURITY.md','CHANGELOG.md','package.json','bin/kryptweave.mjs','src/index.mjs','src/index.d.ts','src/web.mjs','src/web.d.ts','src/release.mjs','src/sentinel.mjs','src/autopilot.mjs','src/quantum.mjs','src/vault-store.mjs','src/vault-store-cli.mjs','docs/VAULT-STORE.md','src/firewall.mjs','docs/FIREWALL.md','docs/INTELLIGENCE.md','src/agent-ready.mjs','docs/AGENT-READY.md','src/contract.mjs','src/contract.d.ts','src/contract-demo.mjs','docs/CONTRACT.md','src/veritas.mjs','src/veritas-worker.mjs','src/veritas-demo-app.mjs','docs/VERITAS.md','src/evidence.mjs','docs/EVIDENCE.md','src/immune.mjs','src/spectre.mjs','src/spectre.d.ts','src/atlas.mjs','src/twin.mjs','src/evolve.mjs','src/sovereign.mjs','docs/SOVEREIGN.md'];
 for(const f of required)if(!files.includes(f))throw Error('Missing required package file: '+f);
 if(files.some(f=>!(/^(?:src|bin|docs)\//.test(f)||['LICENSE','README.md','SECURITY.md','CHANGELOG.md','package.json'].includes(f))||/(?:^|\/)(?:\.env(?:\.|$)|node_modules|\.venv[^/]*|\.git)(?:\/|$)|\.(?:pem|key|kwv)$/i.test(f)))throw Error('Unexpected file in package inventory.');
 if(meta.private!==true)throw Error('Publication guard must remain enabled before owner approval.');
 console.log(`[PASS] npm package inventory: ${files.length} files, expected entry points and license present; private guard enabled.`);
}catch(e){console.error('[BLOCKED] '+e.message);process.exitCode=2;}
