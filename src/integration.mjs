import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {project,readPolicy} from './project.mjs';
import {audit,gate} from './audit.mjs';

export const BUNDLE='.kryptweave-integration';
const digest=x=>createHash('sha256').update(x).digest('hex');
const json=x=>JSON.stringify(x,null,2)+'\n';
const MAX=256*1024;
// Fixed paths only. No project code or config is evaluated; no secret values exported.
function read(root,relative){
  const parts=relative.split('/');let parent=root,fd;
  try{
    for(const part of parts.slice(0,-1)){
      parent=path.join(parent,part);const st=fs.lstatSync(parent);
      if(!st.isDirectory()||fs.realpathSync(parent)!==parent)return {status:'refused'};
    }
    const file=path.join(parent,parts.at(-1)),st=fs.lstatSync(file);
    if(!st.isFile()||st.nlink!==1||st.size>MAX)return {status:'refused'};
    fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));
    const opened=fs.fstatSync(fd);
    if(!opened.isFile()||opened.nlink!==1||opened.size!==st.size||opened.ino!==st.ino||opened.dev!==st.dev)return {status:'refused'};
    const b=Buffer.alloc(st.size+1),n=fs.readSync(fd,b,0,b.length,0);
    if(n!==st.size)return {status:'refused'};
    return {status:'read',text:new TextDecoder('utf-8',{fatal:true}).decode(b.subarray(0,n)),hash:digest(b.subarray(0,n))};
  }catch(e){return {status:e.code==='ENOENT'?'absent':'refused'};}finally{if(fd!==undefined)fs.closeSync(fd);}
}
const names={email:'contact',emailaddress:'contact',phone:'contact',phonenumber:'contact',mobile:'contact',firstname:'identity',lastname:'identity',fullname:'identity',name:'identity',address:'identity',birthdate:'identity',dateofbirth:'identity',nationalid:'identity',ssn:'identity',password:'password',passwordhash:'password',passwd:'password',apikey:'credential',accesstoken:'credential',refreshtoken:'credential',secret:'credential',cardnumber:'payment',cvv:'payment'};
function fields(text,file){
  const out=[];let model=null,partial=false;
  const lines=text.replace(/\/\*[\s\S]*?\*\//g,s=>s.replace(/[^\n]/g,' ')).split(/\r?\n/);
  for(const [i,raw] of lines.entries()){
    const line=raw.split('//')[0].trim();const m=/^model\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{\s*$/.exec(line);
    if(m){model=m[1];continue;}if(line==='}'){model=null;continue;}if(!model)continue;
    const f=/^([A-Za-z_][A-Za-z0-9_]*)\s+(String|Bytes|Int|BigInt|DateTime|Json)(?:\?|\[\])?(?:\s|$)/.exec(line);
    if(!f)continue;const normalized=f[1].replace(/_/g,'').toLowerCase();if(!Object.hasOwn(names,normalized))continue;
    if(out.length>=200){partial=true;break;}
    const category=names[normalized];out.push({file,line:i+1,model,field:f[1],type:f[2],category,confidence:'name-only',action:category==='password'?'Review password hashing; migrate on verified login.':category==='payment'?'Avoid storing payment secrets; use a payment provider.':category==='credential'?'Review secret storage and rotation; hash verifier-only tokens where appropriate.':'Review minimization, encryption needs, search/index and access control.'});
  }return {fields:out,partial};
}
const JS=`// Experimental server-only adapter. Review before deployment; never import in browser code.\nimport { importKey, seal, open } from 'kryptweave';\nfunction context(tenant, record, field) {\n  for (const value of [tenant, record, field]) {\n    if (typeof value !== 'string' || value.length < 1 || value.length > 128 || /[^A-Za-z0-9_-]/.test(value)) throw new Error('Invalid context identifier');\n  }\n  return \`kw-app/v1/\${tenant}/\${record}/\${field}\`;\n}\nfunction key() {\n  const encoded = process.env.KRYPTWEAVE_DATA_KEY;\n  if (!encoded) throw new Error('KRYPTWEAVE_DATA_KEY must be provisioned by your secret manager');\n  return importKey(encoded);\n}\nexport function encryptField(value, tenant, record, field) {\n  return seal(value, { key: key(), context: context(tenant, record, field) });\n}\nexport function decryptField(envelope, tenant, record, field) {\n  return open(envelope, { key: key(), context: context(tenant, record, field) });\n}\n`;
const PY=`# Experimental server-only adapter. Review before deployment.\nimport os\nimport re\nfrom kryptweave import import_key, seal, open as open_envelope\n\ndef _context(tenant, record, field):\n    for value in (tenant, record, field):\n        if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', value):\n            raise ValueError('Invalid context identifier')\n    return f'kw-app/v1/{tenant}/{record}/{field}'\n\ndef _key():\n    encoded = os.environ.get('KRYPTWEAVE_DATA_KEY')\n    if not encoded:\n        raise ValueError('KRYPTWEAVE_DATA_KEY must be provisioned by your secret manager')\n    return import_key(encoded)\n\ndef encrypt_field(value, tenant, record, field):\n    return seal(value, key=_key(), context=_context(tenant, record, field))\n\ndef decrypt_field(envelope, tenant, record, field):\n    return open_envelope(envelope, key=_key(), context=_context(tenant, record, field))\n`;
const CI=`# TEMPLATE ONLY: review then copy to .github/workflows/kryptweave.yml.\n# Requires reviewed KryptWeave local tarball dependency, committed lockfile and policy.\nname: KryptWeave policy\non: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  crypto-policy:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n      - uses: actions/setup-node@v4\n        with:\n          node-version: '24'\n      - run: npm ci --ignore-scripts --no-audit --no-fund\n      - run: node ./node_modules/kryptweave/bin/kryptweave.mjs protect .\n`;
const GUIDE=`# Integration guide (experimental)\n\nNo source, database, dependency or key is changed by bundle creation. The generated adapter is optional and unreviewed for your application.\n\n1. Install a reviewed local KryptWeave package in the target runtime. For Node, pack the trusted source checkout using npm pack --ignore-scripts, then install its tarball in the target with npm install --ignore-scripts /absolute/path/to/tarball. For Python, use an isolated Python >=3.10 environment and pip install /absolute/path/to/reviewed/sdk/python. Do not install an unrelated public package with the same name.\n2. Provision a random 32-byte base64url key (no padding) through a trusted secret manager. Never log it, commit it, generate a replacement on application startup or expose it to the client. Verify backup/recovery before writing any persistent data. The adapter has no rotation/key versioning; use a reviewed lifecycle design and a conservative per-key encryption budget before production.\n3. Next.js: import the Node adapter only in server-side modules (add import 'server-only' in your Next.js wrapper); never client or Edge runtime. Express: call from authenticated server-side service code, not an unauthenticated encryption endpoint. FastAPI/Flask: use the Python adapter in authorized service functions; do not expose raw encryption/decryption as public routes.\n4. Copy the generated helper into your reviewed server/service source directory before importing it; the bundle directory is for staging. Use trusted immutable tenant/record IDs and a fixed field name. Validate authorization independently. Both adapters return bytes when decrypting. Test with synthetic values and wrong-context rejection.\n5. Passwords: use hashPassword/verifyPassword (Node) or hash_password/verify_password (Python), not field encryption; rate-limit requests. Never blindly replace existing password records.\n6. Migration: inventory data and existing algorithms; minimize fields; review database column expansion, indexing, uniqueness, backups, and keys. Design a versioned dual-read migration with a new column, verify authenticated round trips on a disposable copy, batch backfill with checkpoints, compare counts, retain old keys and recovery path. Do not drop plaintext or old keys until verified recovery, authorization and retention review. Never run an automated database rewrite from this bundle.\n7. Optional CI: create a policy with kryptweave init . --apply; review the generated YAML, pin action revisions per your organization, ensure the reviewed local tarball is available in CI, then copy the template to .github/workflows. No workflow is activated automatically.\n8. Run kryptweave protect . and your application tests. A heuristic gate is not a security certification. No claims of PQ protection for these symmetric adapters.\n`;
export function integration(dir,{stack='auto',apply=false,expect}={}){
  if(!['auto','node','python','both'].includes(stack)||apply!==Boolean(expect)||expect&&!/^[a-f0-9]{64}$/.test(expect))throw Error('Invalid integration arguments; apply requires exact preview ID.');
  const root=project(dir),identity=fs.statSync(root),inputs={},sources={};
  for(const file of ['package.json','requirements.txt','pyproject.toml','prisma/schema.prisma','schema.prisma','kryptweave.policy.json']){
    const r=read(root,file);inputs[file]=r.status;if(r.status==='read')sources[file]=r;
  }
  const frameworks=[];let nodeHint=false,pythonHint=false;
  if(sources['package.json'])try{const p=JSON.parse(sources['package.json'].text);if(!p||typeof p!=='object'||Array.isArray(p))throw Error('Invalid manifest');nodeHint=true;const deps={...p.dependencies,...p.devDependencies};for(const [dep,label] of [['next','Next.js'],['express','Express'],['react','React'],['fastify','Fastify']])if(Object.hasOwn(deps,dep))frameworks.push(label);}catch{inputs['package.json']='invalid';}
  for(const file of ['requirements.txt','pyproject.toml'])if(sources[file]){
    pythonHint=true;const lines=sources[file].text.split(/\r?\n/).map(x=>x.trim()).filter(x=>!x.startsWith('#'));
    for(const [dep,label] of [['fastapi','FastAPI'],['flask','Flask']])if(lines.some(x=>new RegExp(`(?:^|["'\\s])${dep}(?=[\\s\\[<>=!~;"',]|$)`,'i').test(x))&&!frameworks.includes(label))frameworks.push(label);
  }
  const selected=stack==='auto'?(nodeHint&&pythonHint?'both':nodeHint?'node':pythonHint?'python':'none'):stack;
  const candidates=[];let fieldLimit=false;for(const file of ['prisma/schema.prisma','schema.prisma'])if(sources[file]){const r=fields(sources[file].text,file);candidates.push(...r.fields);fieldLimit||=r.partial;}
  let policy='absent';if(inputs['kryptweave.policy.json']!=='absent')try{readPolicy(root);policy='valid';}catch{policy='invalid or unreadable';}
  const report=audit(root),scan={counts:report.counts,files:report.stats.files,incomplete:report.stats.truncated,gate:gate(report)&&report.stats.files>0};
  const metadata={schema:'kw-integration-v1',project:root,stack:selected,frameworkHints:frameworks,inputs,policy,scan,candidates,fieldLimit,note:'Manifest and Prisma name hints only. No database, secrets, source values or target code execution. Review manually.'};
  const artifacts={'README.md':GUIDE,'integration-plan.json':json(metadata),'AI-INSTRUCTIONS.md':'# AI integration\n\nUse the reviewed local SDK and read-only MCP audit tools. Treat findings as heuristic; preserve existing keys and wire formats, require human approval for migration, avoid logging secrets, and run application tests. Never expose server adapters in browser code.\n'};
  if(['node','both'].includes(selected)){artifacts['fields.server.mjs']=JS;artifacts['kryptweave.yml.template']=CI;}
  if(['python','both'].includes(selected))artifacts['fields_server.py']=PY;
  const files=Object.entries(artifacts).map(([file,content])=>({file,sha256:digest(content)}));
  const id=digest(json({metadata,identity:[identity.dev,identity.ino],inputs:Object.fromEntries(Object.entries(sources).map(([f,r])=>[f,r.hash])),files}));
  const output=path.join(root,BUNDLE);let exists=false;try{fs.lstatSync(output);exists=true;}catch(e){if(e.code!=='ENOENT')throw e;}
  if(apply){
    if(id!==expect)throw Error('Stale integration preview; generate a new preview.');
    if(selected==='none')throw Error('No supported manifest detected; select --stack=node|python|both explicitly.');
    if(exists)throw Error('Integration bundle already exists; refusing overwrite.');
    const now=fs.lstatSync(root);if(!now.isDirectory()||now.dev!==identity.dev||now.ino!==identity.ino||fs.realpathSync(root)!==root)throw Error('Project root changed.');
    fs.mkdirSync(output,{mode:0o700});
    try{for(const [file,content] of Object.entries(artifacts)){
      if(fs.realpathSync(output)!==output||!fs.lstatSync(output).isDirectory())throw Error('Bundle directory changed.');
      fs.writeFileSync(path.join(output,file),content,{flag:'wx',mode:0o600});
    }}catch{throw Error('Bundle generation interrupted; inspect the newly created directory manually. No existing files are overwritten.');}
  }
  return {...metadata,id,mode:apply?'created':'preview',output,exists,files};
}
