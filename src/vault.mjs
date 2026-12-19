// Experimental local symmetric key ring. No disk writes or remote key service.
import { randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';
import { deriveSecret } from './kdf.mjs';
import { seal, open, generateKey, importKey, exportKey } from './index.mjs';
const MAX_KEYS = 64, MAX_SNAPSHOT = 16384, MAX_RECORD = Math.ceil(16*1024*1024*4/3)+256;
const TOKEN = Symbol('vault constructor');
const id = () => randomBytes(16).toString('hex');
const validId = s => typeof s === 'string' && /^[a-f0-9]{32}$/.test(s);
const b64 = b => b.toString('base64url');
function decode(s, max, exact) {
  if (typeof s !== 'string' || s.length > Math.ceil(max*4/3) || !/^[A-Za-z0-9_-]+$/.test(s)) throw Error('invalid encoding');
  const b = Buffer.from(s,'base64url');
  if (b.length > max || (exact !== undefined && b.length !== exact) || b64(b) !== s) throw Error('invalid encoding');
  return b;
}
function tenantId(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/.test(s)) throw Error('invalid tenant identifier');
  return s;
}
function dataContext(s) {
  if (typeof s !== 'string' || !s.length || !s.isWellFormed() || Buffer.byteLength(s)>512) throw Error('invalid record context');
  return s;
}
async function master(password, salt) {
  if (typeof password !== 'string' || !password.isWellFormed() || Buffer.byteLength(password)<16 || Buffer.byteLength(password)>1024) throw Error('vault passphrase must be 16–1024 UTF-8 bytes');
  return deriveSecret(Buffer.from(password), salt);
}
function aad(tenant,salt) { return Buffer.from(`kryptweave/kwv1/scrypt-n131072-r8-p1/aes-256-gcm\0${tenant}\0${b64(salt)}`); }
function exactFields(obj, fields) { return obj && typeof obj==='object' && !Array.isArray(obj) && Object.keys(obj).length===fields.length && fields.every(k=>Object.hasOwn(obj,k)); }
function parseState(buf, tenant) {
  const data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(buf));
  if (!exactFields(data,['tenant','vaultId','keys']) || data.tenant!==tenant || !validId(data.vaultId) || !Array.isArray(data.keys) || data.keys.length<1 || data.keys.length>MAX_KEYS) throw Error('invalid state');
  const seen=new Set();
  const keys=data.keys.map((row,i)=>{
    if (!exactFields(row,['kid','version','key']) || !validId(row.kid) || seen.has(row.kid) || row.version!==i+1) throw Error('invalid key record');
    seen.add(row.kid);
    return {kid:row.kid,version:row.version,key:importKey(row.key)};
  });
  return {vaultId:data.vaultId,keys};
}
export class LocalVault {
  #tenant; #vaultId; #keys; #locked=false; #pending=false;
  constructor(token,tenant,vaultId,keys) {
    if(token!==TOKEN) throw Error('use createVault or unlockVault');
    this.#tenant=tenant; this.#vaultId=vaultId; this.#keys=keys;
  }
  #ready() { if(this.#locked) throw Error('vault locked'); if(this.#pending) throw Error('vault snapshot operation in progress'); }
  #context(kid,context) {
    // Hash-free injective framing. Base64 avoids expansion of escaped control characters.
    return `kwvr1:${b64(Buffer.from(this.#tenant))}:${this.#vaultId}:${kid}:${b64(Buffer.from(dataContext(context)))}`;
  }
  status() {
    this.#ready();
    const active=this.#keys.at(-1);
    return {tenant:this.#tenant,vaultId:this.#vaultId,activeKid:active.kid,version:active.version,keys:this.#keys.map(k=>({kid:k.kid,version:k.version,status:k===active?'active':'decrypt-only'}))};
  }
  rotate() {
    this.#ready();
    if(this.#keys.length>=MAX_KEYS) throw Error('vault key limit reached; create a new vault and plan migration');
    let kid; do { kid=id(); } while(this.#keys.some(k=>k.kid===kid));
    const version=this.#keys.length+1;
    this.#keys.push({kid,version,key:generateKey()});
    return {kid,version};
  }
  encrypt(data,{context}={}) {
    this.#ready(); const {kid,key}=this.#keys.at(-1);
    return `kwvr1.${this.#vaultId}.${kid}.${seal(data,{key,context:this.#context(kid,context)})}`;
  }
  decrypt(record,{context}={}) {
    this.#ready();
    try {
      if(typeof record!=='string'||record.length>MAX_RECORD) throw Error();
      const p=record.split('.', 8);
      if(p.length!==7||p[0]!=='kwvr1'||p[1]!==this.#vaultId||!validId(p[2])||p[3]!=='kws1') throw Error();
      const key=this.#keys.find(k=>k.kid===p[2])?.key;
      if(!key) throw Error();
      return open(p.slice(3).join('.'),{key,context:this.#context(p[2],context)});
    } catch { throw Error('KryptWeave: invalid vault record, key or context'); }
  }
  reencrypt(record,{context}={}) {
    const data=this.decrypt(record,{context});
    try { return this.encrypt(data,{context}); } finally {data.fill(0);}
  }
  async snapshot(password) {
    this.#ready(); this.#pending=true;
    let secret,pt;
    try {
      const salt=randomBytes(16), iv=randomBytes(12);
      secret=await master(password,salt);
      pt=Buffer.from(JSON.stringify({tenant:this.#tenant,vaultId:this.#vaultId,keys:this.#keys.map(k=>({kid:k.kid,version:k.version,key:exportKey(k.key)}))}));
      const c=createCipheriv('aes-256-gcm',secret,iv,{authTagLength:16}); c.setAAD(aad(this.#tenant,salt));
      const ct=Buffer.concat([c.update(pt),c.final()]);
      return ['kwv1',b64(salt),b64(iv),b64(ct),b64(c.getAuthTag())].join('.');
    } finally { secret?.fill(0); pt?.fill(0); this.#pending=false; }
  }
  lock() { this.#ready(); this.#keys=[]; this.#locked=true; }
}
export function createVault({tenant}={}) { return new LocalVault(TOKEN,tenantId(tenant),id(),[{kid:id(),version:1,key:generateKey()}]); }
export async function unlockVault(snapshot,{tenant,password}={}) {
  tenant=tenantId(tenant);
  let salt,iv,ct,tag,secret,partial,pt;
  try {
    if(typeof snapshot!=='string'||snapshot.length>MAX_SNAPSHOT) throw Error();
    const p=snapshot.split('.', 6); if(p.length!==5||p[0]!=='kwv1') throw Error();
    salt=decode(p[1],16,16); iv=decode(p[2],12,12); ct=decode(p[3],12000); tag=decode(p[4],16,16);
  } catch { throw Error('KryptWeave: invalid vault snapshot'); }
  secret=await master(password,salt);
  try {
    const d=createDecipheriv('aes-256-gcm',secret,iv,{authTagLength:16}); d.setAAD(aad(tenant,salt)); d.setAuthTag(tag);
    partial=d.update(ct); pt=Buffer.concat([partial,d.final()]);
    const state=parseState(pt,tenant);
    return new LocalVault(TOKEN,tenant,state.vaultId,state.keys);
  } catch { throw Error('KryptWeave: invalid vault snapshot, password or tenant'); }
  finally { secret.fill(0); partial?.fill(0); pt?.fill(0); }
}
