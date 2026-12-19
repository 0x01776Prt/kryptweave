// Internal fixed-cost KDF gate shared by SDK passwords and local vaults.
// Not a global lock across worker threads/processes/module copies. Rate-limit callers.
import {scrypt} from 'node:crypto';
import {promisify} from 'node:util';
const derive=promisify(scrypt);
const opts=Object.freeze({N:131072,r:8,p:1,maxmem:160*1024*1024});
let active=false;
export async function deriveSecret(ownedPassword,salt){
  if(active){ownedPassword.fill(0);throw Error('KryptWeave KDF busy; retry under application rate limit');}
  active=true;
  try{return await derive(ownedPassword,salt,32,opts);}
  finally{ownedPassword.fill(0);active=false;}
}
