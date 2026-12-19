// Experimental Web Crypto adapter. Never import server-owned keys into client code.
const MAX = 16 * 1024 * 1024;
const enc = new TextEncoder();
function b64(bytes) {
  const chunks=[];
  for(let i=0;i<bytes.length;i+=8192) chunks.push(String.fromCharCode(...bytes.subarray(i,i+8192)));
  return btoa(chunks.join('')).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
}
function decode(s,max,exact) {
  if(typeof s!=='string'||s.length>Math.ceil(max*4/3)||!/^[A-Za-z0-9_-]*$/.test(s)) throw Error('invalid encoding');
  const raw=atob(s.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-s.length%4)%4));
  const b=Uint8Array.from(raw,c=>c.charCodeAt(0));
  if(b.length>max||(exact!==undefined&&b.length!==exact)||b64(b)!==s)throw Error('invalid encoding');
  return b;
}
function aad(context){
  if(typeof context!=='string'||!context.length||context.length>1024||!context.isWellFormed()||enc.encode(context).length>1024)throw Error('invalid context');
  return enc.encode('kryptweave/kws1/aes-256-gcm\0'+context);
}
function dataBytes(data){
  if(typeof data==='string'){
    if(data.length>MAX||!data.isWellFormed())throw Error('invalid data');
    data=enc.encode(data);
  }
  if(!(data instanceof Uint8Array)||data.byteLength>MAX)throw Error('invalid data');
  return data;
}
function keyCheck(key){
  if(!key||key.type!=='secret'||key.algorithm?.name!=='AES-GCM'||key.algorithm.length!==256)throw Error('expected AES-GCM 256-bit CryptoKey');
}
export async function generateKey(){return crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
export async function importKey(encoded){return crypto.subtle.importKey('raw',decode(encoded,32,32),{name:'AES-GCM'},false,['encrypt','decrypt']);}
export async function seal(data,{key,context}){
  keyCheck(key); const additionalData=aad(context), plaintext=dataBytes(data);
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const body=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData,tagLength:128},key,plaintext));
  return ['kws1',b64(iv),b64(body.subarray(0,-16)),b64(body.subarray(-16))].join('.');
}
export async function open(envelope,{key,context}={}){
  try{
    keyCheck(key);const additionalData=aad(context);
    if(typeof envelope!=='string'||envelope.length>Math.ceil(MAX*4/3)+64)throw Error();
    const p=envelope.split('.',5);if(p.length!==4||p[0]!=='kws1')throw Error();
    const iv=decode(p[1],12,12),ct=decode(p[2],MAX),tag=decode(p[3],16,16);
    const body=new Uint8Array(ct.length+16);body.set(ct);body.set(tag,ct.length);
    return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData,tagLength:128},key,body));
  }catch{throw Error('KryptWeave: invalid envelope, key or context');}
}
