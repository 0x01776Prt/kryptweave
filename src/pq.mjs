// Experimental Node-native PQ profile; see docs/PQ.md before integration.
import * as c from 'node:crypto';
const MAX = 16 * 1024 * 1024;
const PREFIX = 'kwq1';
const SIG = 'kwd1';
const X_LABEL = Buffer.from('5c2e2f2f5e5c', 'hex');
const b64 = b => b.toString('base64url');
function decode(s, max, exact) {
  if (typeof s !== 'string' || s.length > Math.ceil(max * 4 / 3) || !/^[A-Za-z0-9_-]*$/.test(s)) throw Error('invalid encoding');
  const b = Buffer.from(s, 'base64url');
  if (b.length > max || (exact !== undefined && b.length !== exact) || b64(b) !== s) throw Error('invalid encoding');
  return b;
}
function dataBytes(data) {
  if (typeof data !== 'string' && !(data instanceof Uint8Array)) throw TypeError('expected string or bytes');
  if (typeof data === 'string' && !data.isWellFormed()) throw TypeError('invalid Unicode');
  if ((typeof data === 'string' ? Buffer.byteLength(data) : data.byteLength) > MAX) throw RangeError('input too large');
  return Buffer.from(data);
}
function contextBytes(context) {
  if (typeof context !== 'string' || !context.isWellFormed() || !context.length || Buffer.byteLength(context) > 1024) throw TypeError('invalid context');
  return Buffer.from(context);
}
function frame(...parts) {
  return Buffer.concat(parts.flatMap(p => { const n = Buffer.alloc(4); n.writeUInt32BE(p.length); return [n, p]; }));
}
function requirePQ() {
  // No fallback on older runtimes or providers.
  if (typeof c.encapsulate !== 'function' || typeof c.decapsulate !== 'function') throw Error('KryptWeave PQ requires Node.js 24.7+ with ML-KEM and ML-DSA support');
}
function check(k, type, algorithm) {
  if (!(k instanceof c.KeyObject) || k.type !== type || k.asymmetricKeyType !== algorithm) throw TypeError(`expected ${algorithm} ${type} KeyObject`);
  return k;
}
function pair(k, type) {
  return { mlKem: check(k?.mlKem, type, 'ml-kem-768'), x25519: check(k?.x25519, type, 'x25519') };
}
function rawX(k) { return decode(k.export({ format: 'jwk' }).x, 32, 32); }
function publicX(raw) { return c.createPublicKey({format:'jwk',key:{kty:'OKP',crv:'X25519',x:b64(raw)}}); }
function publicPart(k) { return k.export({ format: 'der', type: 'spki' }); }
function dh(priv, pub) {
  const s = c.diffieHellman({ privateKey: priv, publicKey: pub });
  if (s.length !== 32 || c.timingSafeEqual(s, Buffer.alloc(32))) { s.fill(0); throw Error('invalid X25519 agreement'); }
  return s;
}
// Combiner from X-Wing draft revision 11; key representation is KW-specific.
function combine(m, x, ep, recipient) {
  if (m.length !== 32 || x.length !== 32) throw Error('invalid shared secret');
  return c.createHash('sha3-256').update(m).update(x).update(ep).update(recipient).update(X_LABEL).digest();
}
function transcript(pub, kem, ep, context) {
  return frame(Buffer.from('kryptweave/kwq1/ml-kem-768+x25519/hkdf-sha384/aes-256-gcm'), publicPart(pub.mlKem), rawX(pub.x25519), kem, ep, context);
}
function derive(m, x, ep, pub, aad) {
  const combined = combine(m, x, ep, rawX(pub.x25519));
  try { return new Uint8Array(c.hkdfSync('sha384', combined, Buffer.alloc(0), c.createHash('sha384').update(aad).digest(), 32)); }
  finally { combined.fill(0); }
}
export function generatePQKeys() {
  requirePQ();
  const m = c.generateKeyPairSync('ml-kem-768'), x = c.generateKeyPairSync('x25519');
  return { publicKey: { mlKem: m.publicKey, x25519: x.publicKey }, privateKey: { mlKem: m.privateKey, x25519: x.privateKey } };
}
export function pqSeal(data, { publicKey, context }) {
  requirePQ();
  const pub = pair(publicKey, 'public'), pt = dataBytes(data), ctx = contextBytes(context);
  const e = c.generateKeyPairSync('x25519'), ep = rawX(e.publicKey);
  let m, x, key;
  try {
    const encapsulated = c.encapsulate(pub.mlKem); m = encapsulated.sharedKey;
    const kem = encapsulated.ciphertext;
    if (kem.length !== 1088) throw Error('invalid KEM ciphertext');
    x = dh(e.privateKey, pub.x25519);
    const aad = transcript(pub, kem, ep, ctx); key = derive(m, x, ep, pub, aad);
    const iv = c.randomBytes(12), cipher = c.createCipheriv('aes-256-gcm', key, iv, {authTagLength:16});
    cipher.setAAD(aad);
    const ct = Buffer.concat([cipher.update(pt),cipher.final()]);
    return [PREFIX, ...[kem,ep,iv,ct,cipher.getAuthTag()].map(b64)].join('.');
  } finally { m?.fill(0); x?.fill(0); key?.fill(0); pt.fill(0); }
}
export function pqOpen(envelope, { privateKey, context } = {}) {
  requirePQ();
  let m, x, key, partial;
  try {
    const priv = pair(privateKey, 'private'), ctx = contextBytes(context);
    if (typeof envelope !== 'string' || envelope.length > Math.ceil(MAX * 4 / 3) + 1600) throw Error();
    const p = envelope.split('.', 7);
    if (p.length !== 6 || p[0] !== PREFIX) throw Error();
    const kem = decode(p[1],1088,1088), ep = decode(p[2],32,32), iv = decode(p[3],12,12), ct = decode(p[4],MAX), tag = decode(p[5],16,16);
    const pub = { mlKem:c.createPublicKey(priv.mlKem), x25519:c.createPublicKey(priv.x25519) };
    x = dh(priv.x25519, publicX(ep)); m = c.decapsulate(priv.mlKem,kem);
    const aad = transcript(pub,kem,ep,ctx); key = derive(m,x,ep,pub,aad);
    const decipher = c.createDecipheriv('aes-256-gcm',key,iv,{authTagLength:16});
    decipher.setAAD(aad); decipher.setAuthTag(tag);
    partial = decipher.update(ct);
    return Buffer.concat([partial,decipher.final()]);
  } catch { throw Error('KryptWeave: invalid PQ envelope, key or context'); }
  finally { m?.fill(0); x?.fill(0); key?.fill(0); partial?.fill(0); }
}
export function generatePQSigningKeys() { requirePQ(); return c.generateKeyPairSync('ml-dsa-65'); }
function signedMessage(data, context) { return frame(Buffer.from('kryptweave/kwd1/ml-dsa-65'),contextBytes(context),dataBytes(data)); }
export function pqSign(data, {privateKey, context}) {
  requirePQ();
  const key = check(privateKey,'private','ml-dsa-65');
  const sig = c.sign(null,signedMessage(data,context),key);
  if (sig.length !== 3309) throw Error('invalid signature length');
  return `${SIG}.${b64(sig)}`;
}
export function pqVerify(data, signature, {publicKey, context} = {}) {
  requirePQ();
  try {
    const key = check(publicKey,'public','ml-dsa-65');
    if (typeof signature !== 'string' || signature.length !== 4417 || !signature.startsWith(`${SIG}.`)) return false;
    return c.verify(null,signedMessage(data,context),key,decode(signature.slice(5),3309,3309));
  } catch { return false; }
}
// Active backend probe; performs ephemeral operations, never persists keys.
export function pqStatus() {
  try {
    const keys = generatePQKeys(), signing = generatePQSigningKeys(), context = 'kryptweave/self-test';
    const ok = pqOpen(pqSeal('probe',{publicKey:keys.publicKey,context}),{privateKey:keys.privateKey,context}).toString() === 'probe' && pqVerify('probe',pqSign('probe',{privateKey:signing.privateKey,context}),{publicKey:signing.publicKey,context});
    return {available:ok,node:process.version,openssl:process.versions.openssl,profile:'kwq1',signature:'kwd1',experimental:true};
  } catch { return {available:false,node:process.version,openssl:process.versions.openssl,profile:'kwq1',signature:'kwd1',experimental:true}; }
}
