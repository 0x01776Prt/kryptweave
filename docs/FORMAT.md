# Experimental format registry (0.9)

All formats use unpadded, canonical base64url. They are not finalized standards.

- `kws1.<nonce>.<ciphertext>.<tag>`: AES-256-GCM with a 32-byte secret key, 12-byte random nonce, 16-byte authentication tag, maximum plaintext 16 MiB. Empty ciphertext is valid. AAD is UTF-8 of `kryptweave/kws1/aes-256-gcm` followed by one zero byte and the nonempty context (at most 1024 UTF-8 bytes, well-formed Unicode). The format has no sender identity, key identifier or embedded context; application must supply trusted context and key. Unknown versions fail closed.
- `kwp1.<salt>.<derived>`: scrypt, 16-byte random salt, 32-byte result, N=131072, r=8, p=1. Nonempty well-formed UTF-8 password up to 1024 bytes; no normalization. No attacker-controlled cost parameters. Unknown versions reject. Operational failures may throw.
- `kw1.<body>`: original Go HPKE recipient format; see weave.go. It is not byte-compatible with `kws1` and remains an experimental separate profile.

Do not automatically migrate ciphertext or passwords across these formats. A future migration needs version-specific decoding, authenticated recovery, key inventory, and verified rollback.

`kws1` is shared by Node, Python, Go (symmetric module) and Web Crypto; `kwp1` by Node and Python. See [INTEROP.md](INTEROP.md). For cross-runtime text, use well-formed UTF-8 without normalization; use bytes for binary. Since v0.9 Node rejects ill-formed Unicode rather than silently replacing unpaired surrogates. Valid UTF-8 wire formats are unchanged. Other formats: [PQ.md](PQ.md), [VAULT.md](VAULT.md).
