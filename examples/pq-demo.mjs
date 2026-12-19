import assert from 'node:assert/strict';
import {pqStatus,generatePQKeys,pqSeal,pqOpen,generatePQSigningKeys,pqSign,pqVerify} from '../src/index.mjs';
const status=pqStatus();
console.log(`KRYPTWEAVE / POST-QUANTUM LAB | ${status.node} | OpenSSL ${status.openssl}`);
if(!status.available){console.error('Native PQ unavailable. Use a supported Node.js 24.7+ build. No fallback.');process.exit(2);}
const k=generatePQKeys(),s=generatePQSigningKeys(),context='demo/invoice/42',message='Synthetic invoice: 42';
const envelope=pqSeal(message,{publicKey:k.publicKey,context});
assert.equal(pqOpen(envelope,{privateKey:k.privateKey,context}).toString(),message);
console.log('[PASS] ML-KEM-768 + X25519 / AES-256-GCM round trip');
assert.throws(()=>pqOpen(envelope,{privateKey:k.privateKey,context:'wrong'}));console.log('[PASS] Incorrect context rejected');
const other=generatePQKeys();assert.throws(()=>pqOpen(envelope,{privateKey:{mlKem:k.privateKey.mlKem,x25519:other.privateKey.x25519},context}));assert.throws(()=>pqOpen(envelope,{privateKey:{mlKem:other.privateKey.mlKem,x25519:k.privateKey.x25519},context}));console.log('[PASS] Both recipient key components required');
const sig=pqSign(message,{privateKey:s.privateKey,context});assert.ok(pqVerify(message,sig,{publicKey:s.publicKey,context}));console.log('[PASS] ML-DSA-65 signature verified');
assert.equal(pqVerify(message+'!',sig,{publicKey:s.publicKey,context}),false);console.log('[PASS] Modified signed message rejected');
console.log(`Envelope: ${Buffer.byteLength(envelope)} encoded bytes | signature: ${Buffer.from(sig.slice(5),'base64url').length} raw bytes`);
console.log('Experimental profile; no production or interoperability claim.');
