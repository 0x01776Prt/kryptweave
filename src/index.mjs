import { createCipheriv, createDecipheriv, createHash, createSecretKey, randomBytes, timingSafeEqual, KeyObject } from 'node:crypto';
import { deriveSecret } from './kdf.mjs';
const MAX = 16 * 1024 * 1024;
const PREFIX = 'kws1';
const PWH = 'kwp1';
const b64 = b => b.toString('base64url');
function decode(s, max, exact) {
  if (typeof s !== 'string' || s.length > Math.ceil(max * 4 / 3) || !/^[A-Za-z0-9_-]*$/.test(s)) throw Error('invalid encoding');
  const b = Buffer.from(s, 'base64url');
  if (b.length > max || (exact !== undefined && b.length !== exact) || b64(b) !== s) throw Error('invalid encoding');
  return b;
}
function bytes(data, max) {
  if (typeof data !== 'string' && !(data instanceof Uint8Array)) throw TypeError('expected string or bytes');
  if (typeof data === 'string' && !data.isWellFormed()) throw TypeError('invalid Unicode');
  if ((typeof data === 'string' ? Buffer.byteLength(data) : data.byteLength) > max) throw RangeError('input too large');
  return Buffer.from(data);
}
function contextBytes(context) {
  if (typeof context !== 'string' || !context.isWellFormed() || !context.length || Buffer.byteLength(context) > 1024) throw Error('invalid context');
  return Buffer.from('kryptweave/kws1/aes-256-gcm\0' + context);
}
function checkKey(key) {
  if (!(key instanceof KeyObject) || key.type !== 'secret' || key.symmetricKeySize !== 32) throw TypeError('expected 256-bit secret KeyObject');
}
export function generateKey() { return createSecretKey(randomBytes(32)); }
export function importKey(encoded) { return createSecretKey(decode(encoded, 32, 32)); }
// Explicit export. Never log the result or embed it in client code.
export function exportKey(key) { checkKey(key); return b64(key.export()); }
export function seal(data, { key, context }) {
  checkKey(key);
  const aad = contextBytes(context), pt = bytes(data, MAX), iv = randomBytes(12);
  try {
    const c = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    c.setAAD(aad);
    const ct = Buffer.concat([c.update(pt), c.final()]);
    return [PREFIX, b64(iv), b64(ct), b64(c.getAuthTag())].join('.');
  } finally { pt.fill(0); }
}
export function open(envelope, { key, context } = {}) {
  try {
    checkKey(key);
    const aad = contextBytes(context);
    if (typeof envelope !== 'string' || envelope.length > Math.ceil(MAX * 4 / 3) + 64) throw Error();
    const parts = envelope.split('.', 5);
    if (parts.length !== 4 || parts[0] !== PREFIX) throw Error();
    const iv = decode(parts[1], 12, 12), ct = decode(parts[2], MAX), tag = decode(parts[3], 16, 16);
    const d = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    d.setAAD(aad); d.setAuthTag(tag);
    const partial = d.update(ct);
    try { return Buffer.concat([partial, d.final()]); } finally { partial.fill(0); }
  } catch { throw Error('KryptWeave: invalid envelope, key or context'); }
}
export function hash(data) { return createHash('sha3-256').update(bytes(data, MAX)).digest('hex'); }
function passwordBytes(p) {
  if (typeof p !== 'string' || !p.isWellFormed() || !p.length) throw TypeError('expected nonempty password');
  return bytes(p, 1024);
}
// Password and vault operations share one expensive KDF slot per module instance.
export async function hashPassword(password) {
  const salt = randomBytes(16);
  const result = await deriveSecret(passwordBytes(password), salt);
  try { return [PWH, b64(salt), b64(result)].join('.'); }
  finally { result.fill(0); }
}
export async function verifyPassword(password, record) {
  let salt, expected, p;
  try {
    if (typeof record !== 'string' || record.length > 80) return false;
    const parts = record.split('.', 4);
    if (parts.length !== 3 || parts[0] !== PWH) return false;
    salt = decode(parts[1], 16, 16); expected = decode(parts[2], 32, 32); p = passwordBytes(password);
  } catch { return false; }
  const actual = await deriveSecret(p, salt); // Operational errors propagate; not authentication failure.
  try { return timingSafeEqual(expected, actual); } finally { actual.fill(0); }
}

export { generatePQKeys, pqSeal, pqOpen, generatePQSigningKeys, pqSign, pqVerify, pqStatus } from './pq.mjs';
export { LocalVault, createVault, unlockVault } from './vault.mjs';

export {createVaultFile,openVaultFile,rotateVaultFile,backupVaultFile} from './vault-store.mjs';

export {createCryptoFirewall,validateFirewallPolicy,firewallOperations} from './firewall.mjs';
