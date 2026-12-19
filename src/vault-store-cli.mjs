import {createVaultFile,openVaultFile,rotateVaultFile,backupVaultFile} from './vault-store.mjs';
// No passphrase in arguments, environment variables, terminal menu or logs.
export async function vaultStoreCommand(args,input=process.stdin){
  const [action,...rest]=args;
  const paths=rest.filter(s=>!s.startsWith('-')),flags=rest.filter(s=>s.startsWith('-'));
  const rotating=action==='rotate',copy=rotating||action==='backup';
  if(!['init','status','rotate','backup'].includes(action)||paths.length!==(copy?2:1)||flags.length!==(rotating?3:2)||!flags.includes('--password-stdin')||flags.filter(s=>/^--tenant=[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/.test(s)).length!==1||rotating&&flags.filter(s=>/^--expect-version=[1-9][0-9]?$/.test(s)).length!==1)throw Error('Invalid vault-store arguments; see --help.');
  if(input.isTTY)throw Error('Passphrase must be supplied through non-interactive stdin, not typed into an echoing terminal.');
  const b=Buffer.alloc(1026);let n=0;
  try{
    for await(const chunk of input){const c=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);try{if(n+c.length>b.length)throw Error('Invalid passphrase input.');c.copy(b,n);n+=c.length;}finally{c.fill(0);}}
    let password=new TextDecoder('utf-8',{fatal:true}).decode(b.subarray(0,n));
    if(password.endsWith('\n'))password=password.slice(0,-1);
    if(password.includes('\n')||password.includes('\r')||password.includes('\0')||Buffer.byteLength(password)<16||Buffer.byteLength(password)>1024)throw Error('Supply one 16–1024 byte passphrase line.');
    const options={tenant:flags.find(s=>s.startsWith('--tenant=')).slice(9),password};
    if(action==='init')return await createVaultFile(paths[0],options);
    if(action==='backup')return await backupVaultFile(...paths,options);
    if(rotating)return await rotateVaultFile(...paths,{...options,expectedVersion:Number(flags.find(s=>s.startsWith('--expect-version=')).slice(17))});
    const v=await openVaultFile(paths[0],options);try{return v.status();}finally{v.lock();}
  }finally{b.fill(0);}
}
