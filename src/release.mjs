// Offline release integrity. The caller must independently trust the public key.
import fs from 'node:fs';
import path from 'node:path';
import {createHash, createPublicKey, createPrivateKey, sign, verify} from 'node:crypto';
const MAX_ARCHIVE=64*1024*1024;
const NAME=/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
function read(file,max){
  let fd;
  try{
    const st=fs.lstatSync(file);if(!st.isFile()||st.nlink!==1||st.size>max)throw Error('Expected bounded regular single-link file.');
    fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));
    const a=fs.fstatSync(fd);if(!a.isFile()||a.nlink!==1||a.dev!==st.dev||a.ino!==st.ino||a.size!==st.size)throw Error('File changed.');
    const buf=Buffer.alloc(a.size+1);let offset=0;while(offset<buf.length){const n=fs.readSync(fd,buf,offset,buf.length-offset,offset);if(!n)break;offset+=n;}
    const b=fs.fstatSync(fd);if(offset!==a.size||b.size!==a.size||b.mtimeMs!==a.mtimeMs||b.ctimeMs!==a.ctimeMs)throw Error('File changed during read.');return buf.subarray(0,offset);
  }finally{if(fd!==undefined)fs.closeSync(fd);}
}
export function artifactManifest(file){const name=path.basename(file);if(!NAME.test(name))throw Error('Invalid artifact filename.');const bytes=read(file,MAX_ARCHIVE);return {schema:'kw-release-v1',name,bytes:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex')};}
const canonical=m=>Buffer.from(JSON.stringify(m)+'\n');
function validated(m){if(!m||typeof m!=='object'||Array.isArray(m)||Object.keys(m).sort().join(',')!=='bytes,name,schema,sha256'||m.schema!=='kw-release-v1'||typeof m.name!=='string'||!NAME.test(m.name)||!Number.isSafeInteger(m.bytes)||m.bytes<0||m.bytes>MAX_ARCHIVE||typeof m.sha256!=='string'||!/^[0-9a-f]{64}$/.test(m.sha256))throw Error('Invalid release manifest.');return {schema:m.schema,name:m.name,bytes:m.bytes,sha256:m.sha256};}
function parse(file){return validated(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(read(file,4096))));}
function key(file,privateKey=false){const raw=read(file,16384);try{const k=privateKey?createPrivateKey(raw):createPublicKey(raw);if(k.asymmetricKeyType!=='ed25519')throw Error('Ed25519 key required.');if(!privateKey&&!raw.toString('ascii').startsWith('-----BEGIN PUBLIC KEY-----'))throw Error('Explicit public PEM required.');return k;}finally{raw.fill(0);}}
export function writeManifest(artifact,out){const m=artifactManifest(artifact);fs.writeFileSync(out,canonical(m),{flag:'wx',mode:0o644});return m;}
export function signManifest(manifest,privateKey,out){const m=parse(manifest);const signature=sign(null,canonical(m),key(privateKey,true));fs.writeFileSync(out,signature,{flag:'wx',mode:0o644});return {signed:true,algorithm:'Ed25519',manifest:m};}
export function verifyArtifact(artifact,manifest,{publicKey,signature}={}){if(Boolean(publicKey)!==Boolean(signature))throw Error('Provide both trusted public key and signature, or neither.');const expected=parse(manifest);const actual=artifactManifest(artifact);if(!canonical(expected).equals(canonical(actual)))throw Error('Artifact does not match manifest.');if(publicKey){const sig=read(signature,64);if(sig.length!==64||!verify(null,canonical(expected),key(publicKey),sig))throw Error('Signature verification failed.');}return {verified:true,authenticated:!!publicKey,manifest:actual,note:publicKey?'Signature verified against the caller-supplied key; key trust must be established independently.':'Checksum only; no publisher authentication.'};}
