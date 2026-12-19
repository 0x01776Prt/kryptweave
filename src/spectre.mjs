// Opt-in native AES-256-GCM initialization observer. No global hooks or exported key fingerprints.
import {createCipheriv,createDecipheriv,createHmac,randomBytes} from 'node:crypto';
import fs from 'node:fs';
const algorithm='aes-256-gcm';
export function createSpectre({maxOperations=10000,blockReuse=true}={}) {
  if(!Number.isSafeInteger(maxOperations)||maxOperations<1||maxOperations>100000||typeof blockReuse!=='boolean')throw Error('Invalid Spectre options.');
  const salt=randomBytes(32), seen=new Set();
  let encrypt=0,decrypt=0,reuse=0,blocked=0,providerErrors=0,invalid=0,overflow=0,closed=false;
  function init(op,key,nonce){
    if(closed)throw Error('Spectre closed.');
    if(!Buffer.isBuffer(key)||key.length!==32||!Buffer.isBuffer(nonce)||nonce.length!==12){invalid++;throw Error('Expected 32-byte key and 12-byte nonce buffers.');}
    if(encrypt+decrypt>=maxOperations){overflow++;throw Error('Spectre operation budget exhausted.');}
    if(op==='encrypt'){
      encrypt++;
      // Fixed-length, domain-separated input; private, ephemeral lookup only.
      const token=createHmac('sha256',salt).update('kw/spectre/v1\0').update(key).update(nonce).digest('hex');
      if(seen.has(token)){reuse++;if(blockReuse){blocked++;throw Error('Spectre observed repeated key/nonce pair.');}}
      seen.add(token);
    }else decrypt++;
    try{return (op==='encrypt'?createCipheriv:createDecipheriv)(algorithm,key,nonce,{authTagLength:16});}
    catch(e){providerErrors++;throw e;}
  }
  function report(){return {schema:'kw-spectre-v1',scope:'explicit_native_aes_gcm_initializations',algorithm,encrypt,decrypt,observedNonceReuse:reuse,blockedReuse:blocked,providerErrors,invalidInputs:invalid,budgetExceeded:overflow,maxOperations,blockReuse,gate:encrypt>0&&reuse===0&&providerErrors===0&&invalid===0&&overflow===0,productionVerified:false,limitations:['in_process_only','initializations_not_completed_operations','no_cross_process_nonce_history','uninstrumented_calls_unknown','no_raw_key_nonce_or_plaintext_in_report']};}
  return Object.freeze({createCipher:(key,nonce)=>init('encrypt',key,nonce),createDecipher:(key,nonce)=>init('decrypt',key,nonce),report,close(){if(!closed){salt.fill(0);seen.clear();closed=true;}}});
}
export function spectreDemo({repeat=false}={}){
  if(typeof repeat!=='boolean')throw Error('Invalid demo option.');
  const observer=createSpectre(),key=randomBytes(32),nonce=randomBytes(12),message=Buffer.from('synthetic spectre sample');
  try{
    const c=observer.createCipher(key,nonce);const encrypted=Buffer.concat([c.update(message),c.final()]);
    const d=observer.createDecipher(key,nonce);d.setAuthTag(c.getAuthTag());const opened=Buffer.concat([d.update(encrypted),d.final()]);
    if(!opened.equals(message))throw Error('Spectre positive control failed.');opened.fill(0);
    if(repeat){try{observer.createCipher(key,nonce);throw Error('Expected rejection.');}catch(e){if(e.message!=='Spectre observed repeated key/nonce pair.')throw e;}}
    return observer.report();
  }finally{observer.close();key.fill(0);message.fill(0);}
}

// Accept only the known aggregate schema. Imported reports are unsigned/untrusted.
export function readSpectreReport(file){
  const st=fs.lstatSync(file);if(!st.isFile()||st.nlink!==1||st.size>16384)throw Error('Expected bounded regular Spectre report.');
  const fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));
  let r;try{const a=fs.fstatSync(fd);if(!a.isFile()||a.nlink!==1||a.ino!==st.ino||a.dev!==st.dev||a.size!==st.size)throw Error('Spectre report changed.');const b=Buffer.alloc(a.size+1);let n=0;while(n<b.length){const k=fs.readSync(fd,b,n,b.length-n,n);if(!k)break;n+=k;}if(n!==a.size||fs.fstatSync(fd).mtimeMs!==a.mtimeMs)throw Error('Spectre report changed.');const raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b.subarray(0,n));r=JSON.parse(raw);if(raw.replace(/[ \t\r\n]/g,'')!==JSON.stringify(r))throw Error('Invalid Spectre aggregate report encoding.');}finally{fs.closeSync(fd);}
  const counts=['encrypt','decrypt','observedNonceReuse','blockedReuse','providerErrors','invalidInputs','budgetExceeded','maxOperations'];
  const required=['schema','scope','algorithm',...counts,'blockReuse','gate','productionVerified','limitations'];
  const valid=r&&typeof r==='object'&&!Array.isArray(r)&&Object.keys(r).sort().join(',')===required.sort().join(',')&&r.schema==='kw-spectre-v1'&&r.scope==='explicit_native_aes_gcm_initializations'&&r.algorithm===algorithm&&counts.every(k=>Number.isSafeInteger(r[k])&&r[k]>=0)&&r.maxOperations>=1&&r.maxOperations<=100000&&r.encrypt+r.decrypt<=r.maxOperations&&r.observedNonceReuse<=r.encrypt&&r.blockedReuse===(r.blockReuse?r.observedNonceReuse:0)&&r.providerErrors<=r.encrypt+r.decrypt-r.blockedReuse&&typeof r.blockReuse==='boolean'&&r.productionVerified===false&&r.gate===(r.encrypt>0&&r.observedNonceReuse===0&&r.providerErrors===0&&r.invalidInputs===0&&r.budgetExceeded===0)&&JSON.stringify(r.limitations)===JSON.stringify(['in_process_only','initializations_not_completed_operations','no_cross_process_nonce_history','uninstrumented_calls_unknown','no_raw_key_nonce_or_plaintext_in_report']);
  if(!valid)throw Error('Invalid Spectre aggregate report.');
  return Object.fromEntries(['algorithm',...counts,'blockReuse','gate'].map(k=>[k,r[k]]));
}
