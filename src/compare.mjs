import * as crypto from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {pqStatus,generatePQSigningKeys,pqSign,pqVerify} from './pq.mjs';

// Synthetic, local microbenchmarks. Key generation is excluded from timing.
export function compare(){
  const data=Buffer.alloc(4096,42),context='kryptweave/compare/v1',results=[];
  function measure(group,algorithm,operation,fn,bytes){
    const iterations=100;for(let i=0;i<5;i++)fn();const start=performance.now();for(let i=0;i<iterations;i++)fn();const elapsed=performance.now()-start;
    results.push({group,algorithm,operation,iterations,meanMs:elapsed/iterations,opsPerSecond:iterations*1000/elapsed,outputBytes:bytes});
  }
  for(const alg of ['sha256','sha3-256'])measure('hash',alg,'digest',()=>crypto.createHash(alg).update(data).digest(),32);
  for(const [alg,keys,digest,opts] of [
    ['RSA-3072-PSS',crypto.generateKeyPairSync('rsa',{modulusLength:3072}),'sha256',{padding:crypto.constants.RSA_PKCS1_PSS_PADDING,saltLength:32}],
    ['Ed25519',crypto.generateKeyPairSync('ed25519'),null,{}]
  ]){
    const sign=()=>crypto.sign(digest,data,{key:keys.privateKey,...opts}),sig=sign();
    const verify=()=>{if(!crypto.verify(digest,data,{key:keys.publicKey,...opts},sig))throw Error('Signature verification failed.');};verify();
    measure('signature',alg,'sign',sign,sig.length);measure('signature',alg,'verify',verify,sig.length);
  }
  const pq=pqStatus();
  if(pq.available){const keys=generatePQSigningKeys(),sign=()=>pqSign(data,{privateKey:keys.privateKey,context}),sig=sign(),verify=()=>{if(!pqVerify(data,sig,{publicKey:keys.publicKey,context}))throw Error('PQ verification failed.');};verify();const bytes=Buffer.from(sig.slice(5),'base64url').length;measure('signature','ML-DSA-65 (kwd1)','sign',sign,bytes);measure('signature','ML-DSA-65 (kwd1)','verify',verify,bytes);}
  return {schema:'kw-compare-v1',platform:process.platform,arch:process.arch,node:process.version,openssl:process.versions.openssl,inputBytes:data.length,pqAvailable:pq.available,results,note:'Local synthetic timings; key generation excluded. Different algorithms, security properties and framing; no security or overall speed ranking. PQ unavailable is not a fallback.'};
}
export function formatCompare(r){return [`CRYPTO COMPARISON | ${r.platform}/${r.arch} | ${r.node} | ${r.inputBytes} bytes`,...r.results.map(x=>`${x.algorithm.padEnd(19)} ${x.operation.padEnd(7)} ${x.meanMs.toFixed(4)} ms | ${Math.round(x.opsPerSecond)} ops/s | ${x.outputBytes} output bytes`),...(r.pqAvailable?[]:['ML-DSA-65 unavailable on this runtime.']),r.note].join('\n');}
