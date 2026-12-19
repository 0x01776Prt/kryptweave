import {generateKey,seal,open,hash,hashPassword,verifyPassword} from '../src/index.mjs';
const key=generateKey(), context='demo/customer/42/email';
const envelope=seal('demo@example.invalid',{key,context});
console.log('Envelope:',envelope);
console.log('Recovered synthetic data:',open(envelope,{key,context}).toString());
try { open(envelope,{key,context:'demo/customer/43/email'}); } catch { console.log('Wrong context: rejected'); }
console.log('SHA3-256:',hash('demo'));
const record=await hashPassword('synthetic demo password');
console.log('Password verification:',await verifyPassword('synthetic demo password',record));
