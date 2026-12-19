// Experimental immutable snapshot files. Single operator, trusted POSIX directory.
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
import {createVault,unlockVault} from './vault.mjs';
const MAX=16384;
function location(file){
  if(typeof process.getuid!=='function'||!fs.constants.O_NOFOLLOW||!fs.constants.O_NONBLOCK)throw Error('Vault storage requires a supported POSIX filesystem.');
  if(typeof file!=='string'||!path.isAbsolute(file)||path.normalize(file)!==file||!file.endsWith('.kwv')||!/^[-A-Za-z0-9_.]+\.kwv$/.test(path.basename(file)))throw Error('Use an absolute normalized .kwv filename.');
  const parent=path.dirname(file),s=fs.lstatSync(parent);
  if(!s.isDirectory()||s.uid!==process.getuid()||(s.mode&0o077)!==0||fs.realpathSync(parent)!==parent)throw Error('Use a canonical, owner-only directory (mode 0700).');
  return parent;
}
function read(file){
  location(file);
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  try{
    const s=fs.fstatSync(fd);
    if(!s.isFile()||s.nlink!==1||s.uid!==process.getuid()||(s.mode&0o077)!==0||s.size<1||s.size>MAX)throw Error('Unsafe vault snapshot file.');
    const b=Buffer.alloc(MAX+1);let n=0;
    while(n<b.length){const count=fs.readSync(fd,b,n,b.length-n,null);if(!count)break;n+=count;}
    const after=fs.fstatSync(fd);
    if(n!==s.size||after.size!==s.size||after.mtimeMs!==s.mtimeMs||after.ctimeMs!==s.ctimeMs)throw Error('Snapshot changed while reading.');
    return new TextDecoder('utf-8',{fatal:true}).decode(b.subarray(0,n));
  }finally{fs.closeSync(fd);}
}
function vacant(file){
  location(file);
  try{fs.lstatSync(file);}catch(e){if(e.code==='ENOENT')return;throw e;}
  throw Error('Destination already exists; snapshots are never replaced.');
}
function publish(file,snapshot){
  vacant(file);
  const dir=path.dirname(file),tmp=path.join(dir,`.kw-tmp-${randomBytes(16).toString('hex')}`);
  let fd,owned=false,published=false;
  try{
    fd=fs.openSync(tmp,'wx',0o600);owned=true;
    fs.writeFileSync(fd,snapshot,'utf8');fs.fsyncSync(fd);fs.closeSync(fd);fd=undefined;
    // Hard link publishes the complete file without ever replacing a destination.
    fs.linkSync(tmp,file);published=true;fs.unlinkSync(tmp);owned=false;
    const d=fs.openSync(dir,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY);
    try{fs.fsyncSync(d);}finally{fs.closeSync(d);}
    if(read(file)!==snapshot)throw Error('Persisted snapshot bytes differ.');
  }catch(e){
    if(published)throw Error('Snapshot publication occurred but durability/readback was not confirmed; inspect the destination before proceeding.');
    throw e;
  }finally{if(fd!==undefined)fs.closeSync(fd);if(owned)fs.unlinkSync(tmp);}
}
async function checkedSnapshot(vault,options){
  const snapshot=await vault.snapshot(options.password),check=await unlockVault(snapshot,options);
  try{if(JSON.stringify(check.status())!==JSON.stringify(vault.status()))throw Error('Snapshot metadata mismatch.');}finally{check.lock();}
  return snapshot;
}
export async function createVaultFile(file,options){
  vacant(file);const v=createVault(options);
  try{const snapshot=await checkedSnapshot(v,options);publish(file,snapshot);return v.status();}finally{v.lock();}
}
export async function openVaultFile(file,options){return unlockVault(read(file),options);}
export async function rotateVaultFile(source,destination,options){
  vacant(destination);const v=await openVaultFile(source,options);
  try{
    if(!Number.isSafeInteger(options.expectedVersion)||options.expectedVersion!==v.status().version)throw Error('Source version does not match explicit expectedVersion.');
    v.rotate();const snapshot=await checkedSnapshot(v,options);publish(destination,snapshot);return v.status();
  }finally{v.lock();}
}
export async function backupVaultFile(source,destination,options){
  vacant(destination);const snapshot=read(source),v=await unlockVault(snapshot,options);
  try{publish(destination,snapshot);return v.status();}finally{v.lock();}
}
