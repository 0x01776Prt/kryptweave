import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {mkdtemp,writeFile,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createVault,unlockVault} from '../src/index.mjs';
const password=randomBytes(32).toString('base64url'), tenant='demo-shop', options={context:'customer/42/email'};
const dir=await mkdtemp(join(tmpdir(),'kw-vault-'));
try {
  const vault=createVault({tenant}), old=vault.encrypt('demo@example.invalid',options), before=vault.status().activeKid;
  const next=vault.rotate(); assert.notEqual(next.kid,before); assert.equal(vault.status().keys[0].status,'decrypt-only'); console.log('[PASS] New active key; old key decrypt-only');
  assert.equal(vault.decrypt(old,options).toString(),'demo@example.invalid'); console.log('[PASS] Old data remains readable');
  const migrated=vault.reencrypt(old,options); assert.equal(migrated.split('.')[2],next.kid); console.log('[PASS] Explicit migration to active key');
  const file=join(dir,'backup.kwv'); await writeFile(file,await vault.snapshot(password),{flag:'wx',mode:0o600}); vault.lock(); assert.throws(()=>vault.decrypt(old,options)); console.log('[PASS] Encrypted snapshot saved; vault locked');
  const saved=await readFile(file,'utf8'); const restored=await unlockVault(saved,{tenant,password}); assert.equal(restored.decrypt(old,options).toString(),'demo@example.invalid'); assert.equal(restored.decrypt(migrated,options).toString(),'demo@example.invalid'); console.log('[PASS] Backup restored with both key versions');
  await assert.rejects(unlockVault(saved,{tenant:'other-shop',password})); assert.throws(()=>restored.decrypt(old,{context:'customer/99/email'})); console.log('[PASS] Wrong tenant and record context rejected');
  restored.lock(); console.log('Experimental local vault; no real data or persistent files changed.');
} finally {await rm(dir,{recursive:true,force:true});}
