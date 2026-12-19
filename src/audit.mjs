import fs from 'node:fs';
import path from 'node:path';
import { rules } from './rules.mjs';
import { isAstFile, scanAst } from './ast.mjs';
const ext = new Set('.js .mjs .cjs .ts .tsx .jsx .py .go .rs .java .cs .c .cpp .h .php .rb .swift .kt'.split(' '));
const excluded = new Set(['node_modules','vendor','dist','build','coverage','target','__pycache__','venv']);
const MAX_FILE = 1024 * 1024, MAX_FILES = 5000, MAX_BYTES = 64 * 1024 * 1024, MAX_FINDINGS = 2000, MAX_ENTRIES = 50000;
const secretName = /(?:^|[._-])(?:secret[s]?|credential[s]?|private[_-]?key|env)(?:[._-]|$)/i;
function projectProfile(root) {
  let fd;
  try {
    fd=fs.openSync(path.join(root,'package.json'),fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));
    const st=fs.fstatSync(fd);
    if(!st.isFile()||st.nlink!==1||st.size>256*1024) return {frameworks:[],status:'unavailable'};
    const b=Buffer.alloc(st.size+1), n=fs.readSync(fd,b,0,b.length,0);
    if(n!==st.size) return {frameworks:[],status:'unavailable'};
    const data=JSON.parse(b.subarray(0,n).toString('utf8'));
    const dep={...data.dependencies,...data.devDependencies};
    const names=[['next','Next.js'],['react','React'],['express','Express'],['fastify','Fastify'],['vue','Vue'],['@sveltejs/kit','SvelteKit'],['@nestjs/core','NestJS']];
    return {frameworks:names.filter(([k])=>Object.hasOwn(dep,k)).map(([,label])=>label),status:'manifest-only'};
  } catch {return {frameworks:[],status:'unavailable'};} finally {if(fd!==undefined) fs.closeSync(fd);}
}
export function audit(directory) {
  const root = fs.realpathSync(directory);
  if (!fs.statSync(root).isDirectory()) throw Error('expected directory');
  const findings = [], stats = { files: 0, bytes: 0, skipped: 0, entries: 0, astFiles: 0, heuristicFiles: 0, parseErrors: 0, truncated: false };
  const pending = [root];
  // Best effort directory checks; concurrent hostile filesystem changes are not sandboxed.
  outer: while (pending.length) {
    const dir = pending.pop();
    let entries;
    try {
      if (!fs.lstatSync(dir).isDirectory() || fs.realpathSync(dir)!==dir) throw Error('directory changed');
      const handle=fs.opendirSync(dir);
      entries=[];
      try {
        for(let e; (e=handle.readSync())!==null;){
          if(entries.length>=MAX_ENTRIES-stats.entries){stats.truncated=true;break;}
          entries.push(e);
        }
      } finally {handle.closeSync();}
      entries.sort((a,b)=>a.name.localeCompare(b.name,'en'));
    }
    catch { stats.skipped++; stats.truncated=true; continue; }
    for (const e of entries) {
      if (++stats.entries > MAX_ENTRIES || stats.files >= MAX_FILES || stats.bytes >= MAX_BYTES || findings.length >= MAX_FINDINGS) { stats.truncated = true; break outer; }
      if (e.name.startsWith('.') || excluded.has(e.name) || secretName.test(e.name)) { stats.skipped++; continue; }
      if (e.isSymbolicLink()) { stats.skipped++; stats.truncated=true; continue; }
      const file = path.join(dir,e.name);
      if (e.isDirectory()) { pending.push(file); continue; }
      if (!e.isFile() || !ext.has(path.extname(e.name).toLowerCase())) continue;
      let fd, content;
      try {
        fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
        const st = fs.fstatSync(fd);
        if (!st.isFile() || st.nlink !== 1 || st.size > MAX_FILE || st.size + stats.bytes > MAX_BYTES) { stats.skipped++; stats.truncated = true; continue; }
        const buf = Buffer.alloc(st.size + 1), n = fs.readSync(fd,buf,0,buf.length,0);
        if (n !== st.size) { stats.skipped++; stats.truncated=true; continue; }
        content = new TextDecoder('utf-8',{fatal:true}).decode(buf.subarray(0,n));
        stats.bytes += n;
      } catch { stats.skipped++; stats.truncated=true; continue; } finally { if (fd !== undefined) fs.closeSync(fd); }
      stats.files++;
      const rel = path.relative(root,file).split(path.sep).join('/');
      if (isAstFile(file)) {
        try {
          const r=scanAst(content,rel,MAX_FINDINGS-findings.length);
          if (!r.parseError) {
            stats.astFiles++; findings.push(...r.findings);
            if(r.incomplete) stats.truncated=true;
            if(findings.length>=MAX_FINDINGS) {stats.truncated=true;break outer;}
            continue;
          }
        } catch { /* parser failed: fallback explicitly incomplete */ }
        stats.parseErrors++; stats.truncated=true;
      }
      stats.heuristicFiles++;
      for (const [idx,line] of content.split(/\r?\n/).entries()) {
        if (line.length > 16384) { stats.truncated = true; continue; }
        for (const {id,severity,pattern,title,guidance} of rules) {
          if (pattern.test(line)) findings.push({id,severity,file:rel,line:idx+1,title,guidance,confidence:'heuristic',analysis:'line-match'});
          if (findings.length >= MAX_FINDINGS) { stats.truncated = true; break outer; }
        }
      }
    }
  }
  findings.sort((a,b)=>a.file.localeCompare(b.file,'en') || a.line-b.line || a.id.localeCompare(b.id));
  const counts = {high:0,medium:0,info:0};
  // Labels are path hints only, not proof that a file is excluded from deployment.
  // Never weaken the gate based on a label.
  const scopeCounts={source:0,test:0,example:0};
  for (const f of findings) {
    counts[f.severity]++;
    f.scope = /(^|\/)(fixtures?|tests?|__tests__)(\/|$)|(?:\.test|\.spec)\.[^/]+$|(^|\/)test_[^/]+$/.test(f.file)?'test':/(^|\/)(examples?|demos?)(\/|$)/.test(f.file)?'example':'source';
    scopeCounts[f.scope]++;
  }
  return {schema:'kw-audit-v1',method:'ast-and-heuristic',project:projectProfile(root),stats,counts,scopeCounts,findings};
}
export function plan(report) {
  return {schema:'kw-plan-v1',mode:'read-only',steps:[...new Set(report.findings.map(f=>f.id))].map(id=>{
    const f=report.findings.find(f=>f.id===id);
    return {id,severity:f.severity,action:f.guidance,locations:report.findings.filter(f=>f.id===id).map(({file,line})=>({file,line}))};
  }),truncated:report.stats.truncated,notes:['Review matches manually; no code or data is modified.','Back up and test migration; do not delete old keys before verified recovery.']};
}
export function gate(report, threshold='high') {
  if (!['high','medium','info','none'].includes(threshold)) throw Error('invalid threshold');
  const severity = {high:3,medium:2,info:1,none:4};
  return !report.stats.truncated && !report.findings.some(f=>severity[f.severity]>=severity[threshold]);
}
