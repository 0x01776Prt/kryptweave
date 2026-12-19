// A small independent file-backed synthetic application. Native Node Crypto only.
// Plaintext test keys in scratch files are intentional; NEVER deploy this example.
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createCipheriv,createDecipheriv,createHash} from 'node:crypto';
import {isDemoAuthRejection} from './contract-demo.mjs';
const enc=v=>Buffer.from(v,'base64');
function seal(bytes,key,context){const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv,{authTagLength:16});c.setAAD(Buffer.from(context));const body=Buffer.concat([c.update(bytes),c.final()]);return Buffer.concat([iv,c.getAuthTag(),body]);}
function open(bytes,key,context){if(bytes.length<28)return null;const d=createDecipheriv('aes-256-gcm',key,bytes.subarray(0,12),{authTagLength:16});d.setAAD(Buffer.from(context));d.setAuthTag(bytes.subarray(12,28));const p=d.update(bytes.subarray(28));try{let tail;try{tail=d.final();}catch(e){if(isDemoAuthRejection(e))return null;throw e;}try{return Buffer.concat([p,tail]);}finally{tail.fill(0);}}finally{p.fill(0);}}
const read=p=>JSON.parse(fs.readFileSync(p,'utf8'));
const write=(p,v)=>fs.writeFileSync(p,JSON.stringify(v),{mode:0o600});
const name=(t,r)=>createHash('sha256').update(JSON.stringify([t,r])).digest('hex')+'.json';
const ctx=(t,r)=>JSON.stringify([t,r]);
export async function handle({op,state,args,variant}){
  if(op==='seal'||op==='open'){
    const context=variant==='context'?'fixed':args.context;
    const out=(op==='seal'?seal:open)(enc(args.bytes),enc(args.key),context);return out===null?null:out.toString('base64');
  }
  const records=path.join(state,'records'),keyFile=path.join(state,'keys.json');
  if(op==='restore'){fs.cpSync(args.source,state,{recursive:true});return true;}
  fs.mkdirSync(records,{recursive:true,mode:0o700});
  if(!fs.existsSync(keyFile))write(keyFile,{active:1,keys:{1:randomBytes(32).toString('base64')}});
  const ring=read(keyFile);
  if(op==='rotate'){
    ring.active++;if(variant==='rotation')ring.keys={};ring.keys[ring.active]=randomBytes(32).toString('base64');write(keyFile,ring);return ring.active;
  }
  if(op==='backup'){
    fs.copyFileSync(keyFile,path.join(args.destination,'keys.json'));
    if(variant!=='backup')fs.cpSync(records,path.join(args.destination,'records'),{recursive:true});return true;
  }
  const file=path.join(records,name(args.tenant,args.record));
  if(op==='put'){
    if(variant==='volatile')return ring.active;
    const v={tenant:args.tenant,record:args.record,version:ring.active};
    if(variant==='plaintext')v.plaintext=args.value;
    else v.envelope=seal(Buffer.from(args.value),enc(ring.keys[ring.active]),ctx(args.tenant,args.record)).toString('base64');
    write(file,v);return ring.active;
  }
  if(op==='get'){
    let actual=file;
    if(!fs.existsSync(actual)&&variant==='tenant'){
      const candidate=fs.readdirSync(records).find(n=>read(path.join(records,n)).record===args.record);if(candidate)actual=path.join(records,candidate);
    }
    if(!fs.existsSync(actual))return null;
    const v=read(actual);if(variant!=='tenant'&&(v.tenant!==args.tenant||v.record!==args.record))return null;
    if(v.plaintext!==undefined)return v.plaintext;
    const k=ring.keys[v.version];if(!k)return null;
    return open(enc(v.envelope),enc(k),ctx(v.tenant,v.record))?.toString()??null;
  }
  throw Error('unknown operation');
}
