import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import ts from 'typescript';
import { isAstFile } from './ast.mjs';

// Deliberately narrow: only direct, top-level, imported node:https Agent construction.
// Never execute the target, load its configuration, or resolve its dependencies.
const digest = x => createHash('sha256').update(x).digest('hex');
const hex = /^[a-f0-9]{64}$/;
const fail = msg => { throw new Error(msg); };
function target(directory, relative) {
  const root=fs.realpathSync(directory);
  if(!fs.statSync(root).isDirectory()) fail('expected directory');
  if(typeof relative!=='string'||relative.includes('\\')||relative.includes('\0')||path.isAbsolute(relative)||relative.split('/').some(p=>!p||p.startsWith('.')||['node_modules','vendor','dist','build','coverage','target','venv','__pycache__'].includes(p))||/(?:^|[\/._-])(?:secrets?|credentials?|private[_-]?key|env)(?:[\/._-]|$)/i.test(relative)||!isAstFile(relative)) fail('expected a visible relative JS/TS source file');
  let current=root;
  const parts=relative.split('/');
  for(const [i,p] of parts.entries()) {
    current=path.join(current,p);
    const st=fs.lstatSync(current);
    if(st.isSymbolicLink()||(i<parts.length-1?!st.isDirectory():!st.isFile()||st.nlink!==1)) fail('symlink, hardlink or invalid target refused');
  }
  return {root,file:current,relative};
}
function read(file, limit=1024*1024) {
  const fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));
  try {
    const st=fs.fstatSync(fd);
    if(!st.isFile()||st.nlink!==1||st.size>limit||(st.mode&0o7000)!==0) fail('invalid or oversized file');
    const b=Buffer.alloc(st.size+1),n=fs.readSync(fd,b,0,b.length,0);
    if(n!==st.size) fail('file changed while reading');
    const bytes=b.subarray(0,n),text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
    if(!Buffer.from(text).equals(bytes)) fail('unsupported encoding');
    return {text,hash:digest(bytes),mode:st.mode&0o777,uid:st.uid,gid:st.gid};
  } finally {fs.closeSync(fd);}
}
function editsFor(text,file) {
  const sf=ts.createSourceFile(file,text,ts.ScriptTarget.Latest,true);
  if(sf.parseDiagnostics.length) fail('source has syntax errors; manual review required');
  const names=new Set();
  for(const s of sf.statements) {
    if(!ts.isImportDeclaration(s)||!ts.isStringLiteral(s.moduleSpecifier)||s.moduleSpecifier.text!=='node:https') continue;
    const c=s.importClause,b=c?.namedBindings;
    if(!c||c.isTypeOnly||!b||!ts.isNamedImports(b)) continue;
    for(const e of b.elements) if(!e.isTypeOnly&&(e.propertyName?.text??e.name.text)==='Agent') names.add(e.name.text);
  }
  // Bind only through a virtual single-file checker. No filesystem access or project code execution.
  const options={noLib:true,noResolve:true,allowJs:true,checkJs:true,target:ts.ScriptTarget.Latest};
  const host={getSourceFile:n=>n===file?sf:undefined,getDefaultLibFileName:()=>'',writeFile:()=>{},getCurrentDirectory:()=>'',getDirectories:()=>[],fileExists:n=>n===file,readFile:n=>n===file?text:undefined,getCanonicalFileName:n=>n,useCaseSensitiveFileNames:()=>true,getNewLine:()=> '\n'};
  const program=ts.createProgram([file],options,host), checker=program.getTypeChecker();
  const edits=[];
  for(const s of sf.statements) {
    if(!ts.isVariableStatement(s)) continue;
    for(const d of s.declarationList.declarations) {
      const n=d.initializer;
      if(!n||!ts.isNewExpression(n)||!ts.isIdentifier(n.expression)||!names.has(n.expression.text)||n.arguments?.length!==1) continue;
      const declarations=checker.getSymbolAtLocation(n.expression)?.declarations;
      if(declarations?.length!==1||!ts.isImportSpecifier(declarations[0])||declarations[0].parent.parent.parent.moduleSpecifier?.text!=='node:https') continue;
      const obj=n.arguments[0];
      // Reject spread, duplicate or computed keys and any other TLS options; no guesswork.
      if(!ts.isObjectLiteralExpression(obj)||obj.properties.length!==1) continue;
      const p=obj.properties[0];
      if(!ts.isPropertyAssignment(p)||!(ts.isIdentifier(p.name)||ts.isStringLiteral(p.name))||p.name.text!=='rejectUnauthorized'||p.initializer.kind!==ts.SyntaxKind.FalseKeyword||p.initializer.getText(sf)!=='false') continue;
      const offset=p.initializer.getStart(sf),pos=sf.getLineAndCharacterOfPosition(offset);
      edits.push({offset,line:pos.line+1,column:pos.character+1,before:'false',after:'true',rule:'KW010'});
    }
  }
  if(edits.length>1000) fail("too many edits; manual review required");
  return edits.sort((a,b)=>a.offset-b.offset);
}
function replace(text,edits,reverse=false) {
  let result=text,delta=0;
  for(const e of edits) {
    const start=e.offset+delta,from=reverse?e.after:e.before,to=reverse?e.before:e.after;
    if(result.slice(start,start+from.length)!==from) fail('patch context mismatch');
    result=result.slice(0,start)+to+result.slice(start+from.length);
    // In reverse, original offsets already reflect preceding restored edits.
    if(!reverse) delta+=to.length-from.length;
  }
  return result;
}
function makePlan(t,r) {
  const edits=editsFor(r.text,t.relative),after=replace(r.text,edits);
  const body={schema:'kw-fix-v1',rootHash:digest(t.root),file:t.relative,beforeHash:r.hash,afterHash:digest(after),edits};
  return {...body,id:digest(JSON.stringify(body)),mode:'preview',warning:'Restores TLS certificate validation; untrusted certificates may stop working. Run application tests. No other fixes are automatic.'};
}
export function preview(directory,relative) {const t=target(directory,relative);return makePlan(t,read(t.file));}
function journalDir(root,create=false) {
  const d=path.join(root,'.kryptweave');
  if(create) try{fs.mkdirSync(d,{mode:0o700});}catch(e){if(e.code!=='EEXIST')throw e;}
  const st=fs.lstatSync(d);
  if(!st.isDirectory()||st.isSymbolicLink()||(process.platform!=='win32'&&((st.mode&0o077)!==0||st.uid!==process.getuid()))) fail('journal directory must be private and owned by current user');
  return d;
}
function atomicReplace(t,old,text) {
  const tmp=path.join(path.dirname(t.file),`.kw-tmp-${randomBytes(16).toString('hex')}`);
  let created=false,fd;
  try {
    fd=fs.openSync(tmp,'wx',0o600);created=true;
    fs.writeFileSync(fd,text,'utf8');fs.fchmodSync(fd,old.mode);fs.fsyncSync(fd);fs.closeSync(fd);fd=undefined;
    const again=target(t.root,t.relative),current=read(again.file);
    if(current.hash!==old.hash||current.mode!==old.mode||current.uid!==old.uid||current.gid!==old.gid) fail('target changed; operation refused');
    if(process.platform!=='win32'&&(old.uid!==process.getuid()||fs.statSync(tmp).gid!==old.gid)) fail('ownership would change; operation refused');
    fs.renameSync(tmp,t.file);created=false;
  } finally {if(fd!==undefined)fs.closeSync(fd);if(created)fs.unlinkSync(tmp);}
}
export function apply(directory,relative,id) {
  if(!hex.test(id??''))fail('expected preview ID');
  const t=target(directory,relative),r=read(t.file),p=makePlan(t,r);
  if(p.id!==id||!p.edits.length)fail('preview stale or no eligible edits');
  const d=journalDir(t.root,true),j=path.join(d,`${id}.json`);
  // The journal contains hashes and fixed literal offsets, never full source or secret values.
  // Exclusive creation ensures a preview cannot silently overwrite existing history.
  const fd=fs.openSync(j,'wx',0o600);
  try{fs.writeFileSync(fd,JSON.stringify(p));fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  atomicReplace(t,r,replace(r.text,p.edits));
  return {status:'applied',id,file:relative,edits:p.edits.length,verification:'Run project tests; use verify for heuristic scan.'};
}
export function rollback(directory,relative,id) {
  if(!hex.test(id??''))fail('expected preview ID');
  const t=target(directory,relative),r=read(t.file),j=path.join(journalDir(t.root),`${id}.json`);
  const p=JSON.parse(read(j).text);
  if(p?.id!==id||p.file!==relative||p.afterHash!==r.hash||!Array.isArray(p.edits)||!p.edits.length||p.edits.length>1000||!p.edits.every((e,i)=>Number.isSafeInteger(e.offset)&&e.offset>=0&&(i===0||e.offset>p.edits[i-1].offset+4)&&e.before==='false'&&e.after==='true'&&e.rule==='KW010'))fail('rollback stale or invalid journal');
  const original=replace(r.text,p.edits,true);
  if(digest(original)!==p.beforeHash||makePlan(t,{text:original,hash:digest(original)}).id!==id)fail('rollback integrity check failed');
  atomicReplace(t,r,original);
  return {status:'rolled-back',id,file:relative,warning:'Original unsafe TLS setting restored. Review before deployment.'};
}
