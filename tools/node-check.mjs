import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const r=spawnSync(process.execPath,['--test','--test-concurrency=2'],{cwd:fileURLToPath(new URL('..',import.meta.url)),stdio:'inherit',timeout:300000});
process.exitCode=r.status===0&&!r.error?0:1;
