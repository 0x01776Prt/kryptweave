import {performance} from 'node:perf_hooks';
import {pqStatus,generatePQKeys,pqSeal,pqOpen,generatePQSigningKeys,pqSign,pqVerify} from '../src/index.mjs';
const status=pqStatus();if(!status.available){console.error('Native PQ unavailable; no fallback.');process.exit(2);}
const k=generatePQKeys(),s=generatePQSigningKeys(),context='bench/4k',data=Buffer.alloc(4096,42),count=500;
function measure(name,fn){for(let i=0;i<30;i++)fn();const start=performance.now();for(let i=0;i<count;i++)fn();const ms=performance.now()-start;return {operation:name,iterations:count,meanMs:+(ms/count).toFixed(3),opsPerSecond:Math.round(count*1000/ms)};}
const env=pqSeal(data,{publicKey:k.publicKey,context}),sig=pqSign(data,{privateKey:s.privateKey,context});
console.log(JSON.stringify({runtime:status,platform:process.platform,arch:process.arch,inputBytes:data.length,envelopeBytes:Buffer.byteLength(env),rawSignatureBytes:3309,results:[measure('hybrid seal',()=>pqSeal(data,{publicKey:k.publicKey,context})),measure('hybrid open',()=>pqOpen(env,{privateKey:k.privateKey,context})),measure('ML-DSA sign',()=>pqSign(data,{privateKey:s.privateKey,context})),measure('ML-DSA verify',()=>{if(!pqVerify(data,sig,{publicKey:s.publicKey,context}))throw Error('verification failed');})]},null,2));
