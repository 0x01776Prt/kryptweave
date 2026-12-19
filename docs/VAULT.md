# Local Vault (experimental v0.6)

The local vault manages only symmetric AES-256 data keys. It is an in-process key ring, not a secret service, operating-system sandbox, HSM, cloud KMS or PQ key manager. All methods require a trusted server-side caller. No automatic disk writes, key deletion, remote access, telemetry, or MCP vault tools.

```js
import { createVault, unlockVault } from 'kryptweave';
const tenant = 'example-shop'; // trusted server-side identity
const vault = createVault({ tenant });
const options = { context: 'customer/42/email' }; // trusted record identity
// Synthetic demo only. Supply a high-entropy backup passphrase from a separate secret store.
const snapshot = await vault.snapshot(backupPassphrase);
// Durably store and independently verify snapshot BEFORE writing any records.
const record = vault.encrypt('demo@example.invalid', options);
const next = vault.rotate();
const rotatedSnapshot = await vault.snapshot(backupPassphrase);
// Durably store & verify rotatedSnapshot BEFORE using the new active key.
const migrated = vault.reencrypt(record, options);
// Caller verifies and atomically commits replacement, retaining previous backup.
vault.lock();
const recovered = await unlockVault(rotatedSnapshot, { tenant, password: backupPassphrase });
console.assert(recovered.decrypt(migrated, options).toString() === 'demo@example.invalid');
```

`backupPassphrase` is intentionally supplied by the application, not a hardcoded value. Demo: `npm run vault:demo`, which creates a temporary mode-0600 snapshot using exclusive create, restores it and cleans up. No production project is modified.

## Formats

`kwv1.<salt>.<iv>.<ciphertext>.<tag>` is an encrypted key-ring snapshot. All fields after prefix are canonical unpadded base64url. Salt 16 random bytes, IV 12 random bytes, tag 16 bytes, AES-256-GCM. A fresh scrypt key is derived for each snapshot from UTF-8 passphrase (16–1024 bytes; minimum is not an entropy guarantee), N=131072, r=8, p=1, 32-byte output, maxmem 160 MiB. AAD is UTF-8 `kryptweave/kwv1/scrypt-n131072-r8-p1/aes-256-gcm`, NUL, tenant, NUL, encoded salt. Ciphertext protects JSON `{tenant,vaultId,keys:[{kid,version,key}]}`; versions start at one and increase consecutively, unique random 128-bit hex IDs, keys are canonical base64url 32-byte secrets. Last key is active; earlier keys are decrypt-only in this API. Up to 64 keys and 16,384 encoded snapshot characters. Tenant ASCII 1–64 characters matching `[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}`. `unlockVault` requires tenant from trusted state. Only authenticated plaintext is parsed, with strict shape and key validation.

`kwvr1.<vaultId>.<kid>.<kws1-envelope>` wraps the existing symmetric SDK format. The existing SDK AAD includes the context string `kwvr1:<base64url(tenant)>:<vaultId>:<kid>:<base64url(UTF8(record context))>`. Context 1–512 UTF-8 bytes, valid Unicode; data up to 16 MiB. Unknown formats rejected without fallback. Vault and key IDs are visible record metadata, not secrets. Tenant identity and record context must be selected by the trusted application, not untrusted clients. Separate vaults generate independent keys; this is logical separation, not an authorization boundary.

## Operational boundaries

- Save and test recovery of each snapshot before any new key is used for persisted data. `rotate()` changes only memory and does not durably commit anything. Use a single serialized owner; the library cannot coordinate multiple processes, transactions, or concurrent writers. A stale snapshot can be restored successfully; external trusted version tracking is required for rollback detection. Loss of the latest snapshot can make new records unrecoverable.
- Rotation leaves older keys available to read. It is not revocation, cryptographic erasure, automatic database migration or a remedy for data already exposed by compromised keys. No key deletion or auto-rotation. Rotate before the usage budget (e.g. at most 2^24 random-IV encryptions per key across all processes, lower as appropriate); usage accounting is external. A key version cap requires planned migration to another vault.
- `reencrypt()` returns new ciphertext only; the caller commits it with application-specific transactional checks. No database access. Never delete old backups until recovery and retention requirements are met.
- `snapshot(newPassword)` can re-protect an unlocked ring with a new password, but old snapshots remain decryptable with their original password. Keep encrypted backups separate from the passphrase, with restrictive permissions and independent durable backups. Offline password guessing is possible; use a high-entropy secret, not a human-memorable weak password. No recovery without a valid snapshot and its password.
- `lock()` discards references and disables the object; JavaScript cannot guarantee memory erasure. Unlocked keys are accessible to a compromised host or process. Do not log plaintext, passwords or snapshot contents. Since v0.9, KDF is bounded to one operation at a time per loaded Node module instance, shared with password hashing; application and OS resource limits still required. No FIPS, compliance, independent audit or production claim.

Further reading: OWASP Cryptographic Storage and Key Management Cheat Sheets. Their guidance does not certify this implementation.
