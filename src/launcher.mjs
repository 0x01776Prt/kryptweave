import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const cli=fs.realpathSync(fileURLToPath(new URL('../bin/kryptweave.mjs',import.meta.url)));
function stat(file){try{return fs.lstatSync(file);}catch(e){if(e.code==='ENOENT')return null;throw e;}}
// User-local convenience link only. Never overwrite another installation or edit shell startup files.
export function launcher(action,{apply=false,home=os.homedir()}={}){
  if(!['install','uninstall'].includes(action)||typeof apply!=='boolean')throw Error('Invalid launcher action.');
  if(!['darwin','linux'].includes(process.platform))throw Error('User-local launcher currently supports macOS and Linux.');
  const root=fs.realpathSync(home);if(root===path.parse(root).root||!fs.statSync(root).isDirectory())throw Error('Invalid home directory.');
  const local=path.join(root,'.local'),bin=path.join(local,'bin'),file=path.join(bin,'kryptweave');
  for(const d of [local,bin]){const s=stat(d);if(s&&(!s.isDirectory()||fs.realpathSync(d)!==d))throw Error('Refusing non-directory or linked launcher parent.');}
  const existing=stat(file),owned=existing?.isSymbolicLink()&&fs.readlinkSync(file)===cli;
  if(existing&&!owned)throw Error('Launcher path already belongs to another installation or file; refusing to replace or remove.');
  if(action==='install'&&apply&&!owned){
    fs.accessSync(cli,fs.constants.X_OK);
    for(const d of [local,bin]){if(!stat(d))fs.mkdirSync(d,{mode:0o700});const s=stat(d);if(!s?.isDirectory()||fs.realpathSync(d)!==d)throw Error('Launcher parent changed.');}
    fs.symlinkSync(cli,file);
  }
  if(action==='uninstall'&&apply&&owned){if(!stat(file)?.isSymbolicLink()||fs.readlinkSync(file)!==cli)throw Error('Launcher changed.');fs.unlinkSync(file);}
  return {schema:'kw-launcher-v1',action,mode:apply?'applied':'preview',path:file,target:cli,previouslyInstalled:!!owned,installed:apply?action==='install':!!owned,pathReady:(process.env.PATH??'').split(path.delimiter).includes(bin),note:'Only a user-local symlink is managed. No sudo, shell profile edits, source deletion or project changes. Node >=22 must be on PATH; native PQ requires a compatible runtime. Moving this source checkout breaks its link.'};
}
