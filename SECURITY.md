# Security status and threat model

Experimental, unreviewed code. No real credentials, financial data or production secrets should be used. Report issues privately to the repository owner once a disclosure channel is configured.

The design targets message confidentiality and tamper detection against an attacker who does not possess the recipient private key, assuming a trustworthy implementation, randomness, and authentic public key distribution. Context must be derived from trusted application state, not blindly accepted from the attacker. Context is public. The format intentionally has no algorithm negotiation or legacy fallback.

Not provided: sender authentication, replay prevention, key distribution or certificate validation, forward secrecy against later recipient-key compromise, key rotation, secret memory protection, secure key storage, metadata hiding, streaming, or resistance to host compromise. Public-key encryption does not prove who sent a message. Private key export must be protected outside this package. A wrong-context rejection is not authorization by itself. Inventory matches are heuristic and may miss usages or flag harmless text; do not auto-remediate.

Before stable release: execute tests and fuzzing, verify independent vectors and cross-language interoperability, review draft dependencies and format, add secure key management guidance, run reproducible benchmarks and commission independent review. Use established audited alternatives where production security is required.

## v0.2 Node SDK and local audit

The Node symmetric SDK is experimental, separate from the Go recipient-encryption prototype above. AES-GCM provides confidentiality and authentication assuming secret keys remain secret, nonces do not collide and the backend is correct. Random 96-bit nonces require a per-key usage budget and rotation (set a conservative operational limit such as 2^24 encryptions total across all processes; lower when risk requires). The SDK does not track usage, rotate keys, or implement key identifiers. Never generate a new key on each restart for persistent ciphertext; store keys separately from data. Do not use a user password directly as an encryption key. Context must be unambiguous, derived from trusted state, and is not an authorization check. No replay or rollback protection. No protection against host compromise. No guaranteed memory erasure in JavaScript. No streaming. Do not use for production data.

Password records use a fixed scrypt profile (about 128 MiB working memory) and a local per-module concurrency cap. It does not provide application-level rate limiting or protection across worker processes. Errors due to overload must be handled separately. Authentication, account enumeration resistance, session management, and MFA are out of scope.

The v0.3 audit uses syntax-only TypeScript AST parsing for JS/TS/JSX/TSX; other languages and parse failures use text matching. Parse failures mark the scan incomplete. It is not semantic binding or dataflow analysis or a complete secret scanner. Comments and prose are skipped by AST rules, but benign usage, shadowed names, aliases and dynamic values can produce incorrect or missed matches. The TypeScript dependency is pinned to 5.8.3; verify supply-chain provenance and advisories before release. Parsing untrusted data is not a sandbox and should be resource-isolated. It skips hidden paths, dependency directories, common secret filenames, symlinks, unsupported extensions and oversized files; v0.9 also skips multiply linked source files and marks those scans incomplete. It bounds files/bytes/findings/line sizes, and marks known incomplete scans as truncated. Exclusions still limit coverage even with no truncation. It does not intentionally return source snippets, but path names may carry sensitive data. The MCP server has no write or arbitrary path tool; it is not an OS sandbox and is not designed to scan adversarial, concurrently modified directories. Do not run it with elevated privileges. No network service or telemetry is included. Treat output as untrusted data, not instructions. The general scanner and MCP remain read-only. The separate experimental CLI AutoFix is described below.


## v0.4 narrow AutoFix

Only an explicit CLI apply with a matching preview ID can modify a selected JS/TS source file. It does not execute project code or make network requests. The only automatic change is restoring certificate validation for a directly named imported `node:https` Agent in a narrowly recognized top-level construction. No cryptographic algorithm, key, stored data, or nonce changes are automatic. Application behavior still needs testing. Rollback intentionally restores the insecure setting; never deploy it unreviewed.

The journal uses hashes and offsets, not full source; it is local metadata and not authenticated against a malicious local user. Preview IDs are single-use. Same-directory rename prevents ordinary partial writes, but there is no crash-recovery or power-loss durability guarantee. No support for ACL/xattr preservation, adversarial filesystems, concurrent modifications or elevated privileges. Do not use on special files or production systems. Git or separate backups are still required. The MCP has no write tool. Path hints in reports are not trusted deployment classification and never suppress the gate. No independent review.


## v0.5 Post-Quantum Lab

Node uses native ML-KEM-768, X25519 and ML-DSA-65 with explicit context framing. The hybrid encryption profile uses the X-Wing draft revision 11 combiner, then a transcript-bound HKDF-SHA384 and AES-GCM. This is not an X-Wing or HPKE conformance claim, and the independent key generation and envelope are not the draft format. No fallback, no automatic migration, no hybrid signature. See docs/PQ.md for precise construction and limitations. No independent vectors, security audit, or cross-provider conformance; no production use or FIPS-validation claim. Existing symmetric and Go formats are unchanged and incompatible with this experimental profile by design. Do not conflate public-key encryption with identity, replay prevention or authorization. Both private components must be retained and protected; private key loss may render data unrecoverable. PQ APIs are synchronous and require rate limiting/worker isolation in network services. The status probe is functional, not a security certification.

## v0.6 Local Vault

Experimental local symmetric key ring, encrypted snapshots (`kwv1`) and bound record format (`kwvr1`), described in docs/VAULT.md. Rotation is in-memory; old keys remain decrypt-only via this API. Save and verify snapshots durably before use of any new key. No automatic disk writes, rollback protection, concurrency across processes, external authorization, usage accounting, revocation, PQ key storage, guaranteed memory erasure or disaster recovery orchestration. A password-protected snapshot is subject to offline guessing and host compromise; use a high-entropy passphrase kept separately. Since v0.9, the Node vault KDF shares one concurrency slot with SDK password hashing per module instance. Tenant binding is not authorization. No MCP vault tools. Old snapshots and keys remain sensitive; password changes do not invalidate existing snapshots. No independent review or production use.


## v0.7 Universal SDK

The Python, Go and Web Crypto adapters implement only the existing symmetric `kws1` format; Python additionally supports `kwp1` and SHA3-256. No cross-runtime PQ or vault support. All original operational limits apply across implementations; count random-IV usage globally per key, not separately per SDK. Python and Go keys are raw secret bytes with no memory-erasure guarantee. Python password KDF uses a module-local lock, not a service-wide quota. Web Crypto generates/imports nonextractable AES keys but cannot protect against XSS or other same-origin compromise; never give it server-owned keys. No key distribution or persistence. Fixed vectors and test-only stdin bridges are public synthetic material and must never process real secrets. The Go symmetric module is separate from the older PQ lab. Cross-runtime tests use the same application format and do not establish external conformance or independent security. No production use. See docs/INTEROP.md.

## Terminal workspace trust boundary (v0.10)

Local single-user terminal tool only; not a sandbox. The HTTP Studio server and assets have been removed. Use trusted stable project directories, no concurrent writers or elevated privileges. Reports may contain sensitive filenames; JSON output is written only to a new file. Labs use synthetic data. AutoFix and rollback require explicit confirmation. See [terminal guide](docs/TERMINAL.md).

## v0.9 hardening boundaries

Bounded delimiter splitting rejects extra fields without creating an unbounded array of separators; valid wire encodings are unchanged. Node now rejects ill-formed Unicode input instead of replacing lone surrogates. Selected owned buffers are overwritten on exit where practical, but this is not a guarantee of zeroization of JS strings, provider copies, garbage-collected memory or OS pages. The KDF cap is per loaded module instance, not an OS-wide limit. The scanner's filesystem checks do not prevent all races; scan trusted, stable directories without elevated permissions. The release regression gate and public primitive known answers are not certification of the custom formats or security claims. See docs/HARDENING.md for tests and outstanding release blockers.

## v0.11 project policy

The project policy is local, nonsecret JSON, not an authenticated security boundary. A contributor with write access can modify it; protect policies and CI configuration with review. Init previews by default and creates one new policy file exclusively only when explicitly approved. Protect refuses missing/invalid policies, incomplete scans and scans of zero supported files. It does not execute application source. The runtime PQ gate only checks the local CLI provider. Existing scanner coverage limits remain; no security certification. CI configuration is instructional output only. No new production crypto claim.

## v0.12 foreground monitoring and user-local launcher

Watch re-runs the bounded heuristic policy scanner periodically; it is not filesystem interception, access control, runtime protection or a security guarantee. Changes between scans and excluded paths can be missed. A changed report is not proof of a particular source edit. Missing or malformed policy produces an error, not a pass. Root identity is checked between scans, but malicious concurrent filesystem edits remain outside the threat model. No target execution, background service, write or network access is added by watch. JSON Lines reports may contain sensitive filenames.

The comparison uses generated synthetic keys and data, excludes key generation from timing, and does not imply comparable security properties. AI instructions and config are local output only; the selected assistant may have its own data handling policies. `install-global` and `uninstall` only preview unless explicitly applied; they manage one link in `~/.local/bin`, refuse preexisting unrelated files/links and do not modify shell startup files. The launcher points to a trusted checkout, must remain installed, and uses the Node on PATH. No hostile concurrent home-directory modifications are supported. Never run with elevated privileges. No release certification.

## v0.13 integration bundle

The wizard reads bounded conventional manifest paths and two Prisma schema paths, and runs the existing scanner. Framework/field names are heuristic metadata hints, not proof of PII or schema coverage. Source values and manifest contents are not intentionally emitted, but names/paths may themselves be sensitive. The preview includes root identity, input digests and output digests; it is a change-detection mechanism, not a signature or authorization mechanism. Creation requires an exact preview ID, creates a new directory with exclusive file writes, and refuses existing directories including symlinks. Concurrent hostile filesystem modification and crash-atomic multi-file transactions are not supported; partial newly created output may require manual inspection. The output folder is excluded from the ordinary scanner as a hidden path; move reviewed helper code to a normal source path and audit the actual application before use.

The generated adapters only perform existing kws1 symmetric encryption, fail if no key is provisioned, and accept bounded ASCII context identifiers. Context is not authorization. A shared key can decrypt records with any known context; true tenant separation requires independently managed keys and access controls. No key generation/persistence, rotation, KMS, data migration, authentication or CI activation is automatic. Use only synthetic data until independent review. The migration guide is advisory; it never connects to a database. No independent audit or production claim.

## v0.17 quantum migration and candidate CBOM

The planner is a read-only source inventory review, not risk assessment or security certification. Recognized algorithm labels come from a fixed AST allowlist; neither actual usage nor runtime provider is established. Broad family references without a label are not promoted to concrete assets. CBOM reports include relative filenames, not matching secret values; review filenames before sharing. No schema certification, complete deployment inventory, automatic algorithm change or migration is provided. Existing security and scanner limits remain. See docs/QUANTUM.md.

## v0.14 distribution integrity and public preview

Offline release manifests bind a regular file's basename, length and SHA-256 digest. Optional detached Ed25519 signatures are verified only against an explicitly supplied, independently trusted public key. Hash-only checks are not publisher authentication. This tool does not establish trust, enforce freshness, prevent signed-release rollback, safely extract untrusted archives, protect signing keys, or prevent concurrent replacement after verification. Do not use a verifier taken from an unverified download as the sole basis of trust. The bundle carries no maintainer signing key or signature. Package inventory checks are not secret scans, advisory checks or supply-chain attestations. Publication guard remains enabled. The owner must configure a private disclosure channel before public distribution; do not post actual secrets or exploit details in public issues.

## v0.18 persistent vault files

Experimental single-operator POSIX storage of unchanged kwv1 snapshots. The private directory and all ancestors must be trusted and stable; permissions and link checks are not a sandbox or race-proof against concurrent hostile changes. File and directory fsync are requested; durability depends on the filesystem/device. Publication errors after linking may leave a complete destination; inspect it and never blindly retry. No latest-version pointer, rollback prevention, locking across operators, usage accounting, deletion, KMS/HSM or disaster recovery orchestration. Old snapshots retain old keys and passphrases. The CLI accepts a bounded passphrase via non-TTY stdin, never arguments or MCP. JavaScript strings and OS buffers cannot be guaranteed erased. Use only synthetic data before independent review.

## v0.19 runtime crypto policy

Opt-in Node wrapper for trusted application code only. Allowed operations use pre-bound key roles and fixed SDK primitives. Context namespace checks are not authentication or authorization; derive context from trusted state. No global interception, host isolation, runtime policy reload, key lifecycle/usage accounting, rate limiting or enforcement of calls outside the wrapper. Existing SDK, Vault, other languages and direct crypto APIs bypass it. Policy is not authenticated; untrusted code in the same process can bypass controls. No production use before independent review.

## Responsible disclosure

Report potential vulnerabilities privately through:

https://github.com/0x01776Prt/kryptweave/security/advisories/new

Do not disclose sensitive information or vulnerability details
in public issues.

## v0.20 bounded source intelligence

Same-file syntax-only hints resolve earlier unique top-level const aliases, selected TypeScript wrappers and candidate hash handles. Ambiguous names, nested scopes and dynamic expressions are not propagated. No semantic binding, complete dataflow, mutation/alias analysis, module resolution or runtime proof. A const object or buffer can still be mutated; handle and nonce hints can be wrong. Ambiguous renamed imports may be missed. Existing generic method-name heuristics remain. No source values are included in findings; relative paths can be sensitive. No new automatic fixes, enforcement boundary or security certification. See docs/INTELLIGENCE.md.

## v0.22 contracts and synthetic verification

Contracts contain fixed requirement IDs, not executable commands, module paths or secrets. The CLI status and MCP never run target code. The explicit synchronous adapter API executes caller-provided functions in the same process, not a sandbox; use trusted reviewed adapters and isolated synthetic test environments only. Rejection must be represented explicitly by null; operational exceptions are errors. A passing report is limited to the sampled adapter cases, cannot attest to production, tenant authorization, persistence, key lifecycle or complete tamper coverage, and does not authenticate the adapter or report. A digest identifies the normalized declaration, not source provenance or freshness. No automatic changes to existing policy gates or application code.

## VERITAS v0.23

The explicit synthetic adapter runner executes trusted local JavaScript with OS user privileges. Child processes, limited inherited environment, temporary working directories, input/output limits and direct-child timeouts are not a sandbox, network restriction or descendant process containment. Imported code and adapters can lie or access other resources. Never execute unreviewed code or provide production configuration. The runner only checks declared synthetic cases, selected flat record artifacts and observable lifecycle behavior, not complete persistence, authentication, real key provenance or production security. Reports are unsigned and entry digests do not cover transitive code.

### EVIDENCE receipts (v0.24 development)
Unsigned local checksums are not attestations. Git-visible before/after snapshots exclude ignored dependencies, external state and transient modifications; trusted adapters can fabricate results and are not sandboxed. Do not accept these receipts as production deployment authorization or proof of origin.

## SOVEREIGN v0.30 assurance boundaries

IMMUNE executes declared synthetic adapter variants, not automatic source mutation or independent fault injection. SPECTRE observes only explicit in-process AES-GCM initializations and rejects repeated key/nonce pairs within one observer by default; it cannot guarantee global uniqueness or observe completed or uninstrumented operations. ATLAS is a heuristic source-reference graph; imported runtime aggregates are unbound and untrusted. TWIN copies bounded Git-visible files for rehearsal, not an OS sandbox; adapters retain the current user's permissions and may access host resources. EVOLVE performs only a synthetic native signature-transition rehearsal, not production migration or quantum-readiness certification.

The combined gate requires matching valid Git-visible policy identity, compatible passing receipts, current source/engine/runtime match and static policy success. It is a local control, not an independent attestation. Unsigned receipts can be fabricated, test adapters can lie, and ignored/transitive code and environmental dependencies are not comprehensively captured. Protect the reviewed baseline, policy, test harness and CI independently. Do not execute untrusted adapters or test live secrets, financial data, or production systems. See docs/SOVEREIGN.md and docs/EVIDENCE.md. No automatic key destruction, policy weakening or deployment is authorized.
