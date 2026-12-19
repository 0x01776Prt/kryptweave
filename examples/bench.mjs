import {performance} from 'node:perf_hooks';
import {generateKey,seal,open,hashPassword,verifyPassword} from '../src/index.mjs';
const key=generateKey(), context='benchmark', data=Buffer.alloc(4096), n=1000;
for(let i=0;i<100;i++)open(seal(data,{key,context}),{key,context});
let t=performance.now();
for(let i=0;i<n;i++)open(seal(data,{key,context}),{key,context});
console.log(JSON.stringify({node:process.version,platform:process.platform,arch:process.arch,bytes:data.length,roundTrips:n,roundTripsPerSecond:Math.round(n*1000/(performance.now()-t))}));
t=performance.now(); const r=await hashPassword('synthetic benchmark password'); console.log('scrypt hash ms:',Math.round(performance.now()-t));
t=performance.now(); await verifyPassword('synthetic benchmark password',r); console.log('scrypt verify ms:',Math.round(performance.now()-t));
