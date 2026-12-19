# Persistent vault files (experimental)

The Node SDK stores existing `kwv1` encrypted snapshots as explicitly selected, immutable `.kwv` files. Existing `kwvr1` records remain compatible. This is not an enterprise KMS. Use synthetic data only.

On macOS/Linux create a private directory outside the repository:

```bash
mkdir -m 700 "$HOME/kryptweave-vault-demo"
VAULT_DIR="$(cd "$HOME/kryptweave-vault-demo" && pwd -P)"
```

For this synthetic demonstration only, pipe a disposable passphrase:

```bash
printf '%s\n' 'synthetic-only-demo-passphrase' | ./kryptweave vault-store init "$VAULT_DIR/v1.kwv" --tenant=demo --password-stdin
printf '%s\n' 'synthetic-only-demo-passphrase' | ./kryptweave vault-store rotate "$VAULT_DIR/v1.kwv" "$VAULT_DIR/v2.kwv" --tenant=demo --expect-version=1 --password-stdin
printf '%s\n' 'synthetic-only-demo-passphrase' | ./kryptweave vault-store status "$VAULT_DIR/v2.kwv" --tenant=demo --password-stdin
printf '%s\n' 'synthetic-only-demo-passphrase' | ./kryptweave vault-store backup "$VAULT_DIR/v2.kwv" "$VAULT_DIR/backup-v2.kwv" --tenant=demo --password-stdin
```

For non-demo integrations use a trusted secret input provider; do not put passphrases in command history, shell arguments, logs or source. CLI output contains tenant and key identifiers/version metadata, not raw keys. No automatic current file selection. Verify backups separately and keep protected copies off-device; a same-device copy is not disaster recovery.

SDK: `createVaultFile(path,{tenant,password})`, `openVaultFile(path,{tenant,password})`, `rotateVaultFile(old,new,{tenant,password,expectedVersion})`, `backupVaultFile(old,new,{tenant,password})`. Open returns a `LocalVault`; lock it after use. Rotation preserves old decrypt-only keys in the new snapshot; explicitly select the new file before encrypting new data. Do not call the in-memory `rotate()` on a loaded vault and assume it has persisted. The source file is unchanged. A backup is an authenticated read followed by an exact byte copy. No automatic password change, deletion or application data migration.

Owner-only canonical directories and regular, single-link owner-only files required. Trusted local POSIX filesystems with hard links and file/directory fsync only. Destination creation is exclusive, with an encrypted temporary file; interrupted operations can leave temporary files or an uncertain published destination. Do not use concurrently or with untrusted writers, elevated privileges, network filesystems, or production keys. No rollback protection, KMS/HSM integration or independent audit. See SECURITY.md.
