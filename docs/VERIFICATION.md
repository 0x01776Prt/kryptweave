# Verification report — v0.14.0

Local Linux x64 Node v22.16.0, preinstalled TypeScript 5.8.3: 96 total Node groups, 88 pass, 0 failures, 8 native PQ skips. Four new release tests pass, including wrong key, changed signature, replacement artifact with matching new checksum, malformed manifest and linked inputs. Package dry-run inventory verified (40 files); Python SDK 5/5, scanner 1/1, Go symmetric test/vet, all 48 cross-runtime symmetric cases and two password cross-verifications, generated adapter integration, Vault and AutoFix demos also passed; the full regression gate now has 14 groups and requires native PQ. No new native PQ, root Go PQ, full installer, clean network installation, macOS, Windows, live MCP, actual GitHub Actions, independent security audit or publication verified in this release. No production claim.

User-reported v0.13 MacBook M3: 13/13 release groups, 207,611 bounded fuzz executions without reported failure, 48 symmetric cross-runtime cases, two password cross-verifications and 7/7 integration tests. These are previous-version results.

# Verification report — v0.13.0

Local Linux x64, Node v22.16.0/OpenSSL 3.0.16, preinstalled TypeScript 5.8.3, Python 3.13 with cryptography 46.0.4. Node regression: 92 total, 84 pass, 0 fail, 8 native PQ skips. All seven new integration tests pass. The generated Python/Node adapter round trip succeeds both directions; missing key and wrong context rejected. Python SDK (5) and scanner (1) pass with SDK source on PYTHONPATH. npm pack dry-run and npm-lock CycloneDX SBOM generation succeed. No crypto core or wire format change.

Not verified in this release: clean npm ci, Node 24/native PQ, full 13-group gate, macOS installer, Go regression, real framework deployment, actual GitHub Actions, independent security audit or publication. The bundle only generates staged helpers; no database or actual target application change. The previous v0.12 MacBook log reported 12/12 release regression groups and 124,606 fuzz executions without observed failure; that is not a new v0.13 result.

# v0.10 terminal-first verification

Linux x64 / Node 22.16.0 / OpenSSL 3.0.16 with preinstalled TypeScript 5.8.3: 70 Node test groups, 62 passed, 8 native PQ tests skipped, zero failures. The 6 HTTP Studio-specific groups (5 integration, 1 hardening) were removed with the HTTP UI and replaced with 6 terminal/installer groups; all six passed. Tests cover read-only project switching and scanning, exact TLS apply/rollback approvals, exclusive JSON report creation, synthetic labs, CLI exit codes and non-TTY refusal, and installer dry-run profiles. Actual pseudo-terminal checks: interactive installer dry-run Full selection and terminal audit/doctor/exit both passed. Noninteractive Full preflight on Node 22 rejected missing PQ (exit 2). Bash syntax checks and npm pack dry-run passed. Existing crypto, vault, AST, AutoFix, audit, rule, Web Crypto and KDF source files are byte-identical to v0.9; MCP version metadata updated. No Studio server, assets or commands remain. The standalone Web Crypto SDK is retained. No clean npm ci or full installer download tested here; macOS Homebrew branches, native PQ, full release verification, Python/Go reruns, live MCP clients and GitHub CI remain unverified for this release. No independent security review or package publication.

# v0.9 local verification

Linux x64, Node 22.16.0 / OpenSSL 3.0.16, preinstalled TypeScript 5.8.3: 70 test groups total; 62 passed, 8 native-PQ groups skipped, zero failures. Nine new hardening groups passed, including 1,024 mutations checked by two decoders, two external primitive known-answer tests, shared KDF gate, Unicode, scanner and Studio checks. PQ-specific delimiter-flood branch was not executed. Python 3.13.5 with preinstalled cryptography 46.0.4: five SDK tests passed against an offline local wheel install (no dependencies downloaded); original Python scanner one pass. Go 1.23.2 symmetric SDK tests and vet passed. All 48 symmetric cross-engine round trips and two password cross-verifications passed. Vault and AutoFix disposable demos each passed six checks. npm pack dry-run and lockfile-only CycloneDX generation succeeded. Release gate preflight correctly blocked on missing PQ provider (exit 2). No successful full release-gate run yet. The original root Go PQ toolchain is unavailable here. No new clean npm ci, remote advisory audit, GitHub CI, live browser/MCP integration, independent security audit, or native PQ regression execution performed. v0.8 macOS verification not provided. No publication.

User-reported v0.7 macOS arm64 baseline: Node 56/56, Python 5/5, 48 symmetric cross-engine cases, two password cross-verifications, Go symmetric tests/vet, root Go 1.27.5 test/vet and demo all passed. This is not v0.9 verification.

# Studio v0.8 verification

Linux x64, Node 24.11.1 and 22.16.0, preinstalled TypeScript 5.8.3 (not a clean registry install). Node 24: 61 passed, 0 failed, 0 skipped; Node 22: 53 passed, 0 failed, 8 PQ tests skipped. Original Python scanner: 1 passed. Five new HTTP integration test groups cover loopback/Host/Origin/token and static headers, audit/preview read-only mode, explicit write and exact rollback including stale preview refusal, real synthetic crypto/vault/benchmark operations, malformed input and root replacement. npm pack dry-run includes Studio assets. Actual Chromium navigation was blocked by the test environment; visual layout and browser event/download flow not verified end-to-end. Mac v0.8, GitHub CI and independent security review remain unverified. Python/Go SDK and wire crypto code retained from v0.7, not re-run in this release's environment. No publication.

# Verification report — v0.7.0

User-reported macOS arm64 v0.6 baseline: Node 24.24.0/OpenSSL 4.1.1, clean npm ci, 51/51 Node tests, 8/8 vault subset, six vault demo checks, five PQ demo checks and six AutoFix demo checks. Benchmark (4096 bytes, 500 iterations): seal 4559/s, open 5340/s, sign 1557/s, verify 7016/s. These are v0.6 results, not v0.7.

Actual v0.7 local Linux x64 runs:
- Node 24.11.1/OpenSSL 3.5.4: 56/56 tests, zero failures/skips, including five new Web Crypto/shared-vector tests. Node 22.16.0: 48 passed, eight PQ skips, zero failures. Preinstalled TypeScript 5.8.3 used.
- Python 3.13.5 / cryptography 46.0.4: five new SDK tests and one original scanner test passed. Built and installed the Python package to a temporary target with existing dependencies; installed round trip passed.
- Go 1.23.2: three top-level test groups passed (vectors includes three subtests); go vet passed for the separate symmetric module. The root Go PQ prototype remains untested.
- Interop harness: all 16 writer/reader pairs across Node, Python, Go and Node Web Crypto passed three randomized-envelope payloads per pair (48 round trips). Both Node/Python password-record cross-verifications passed. Fixed project-generated vectors also checked by each implementation. No external conformance claim.
- npm pack dry run includes Web Crypto implementation/declarations. Existing symmetric, PQ, vault, AST, AutoFix, audit and root Go source files compared byte-for-byte with v0.6; unchanged. CLI/MCP version metadata updated.

Not verified: clean npm ci or clean networked Python dependency installation in this runtime, actual browser/bundler execution, macOS/Windows v0.7, root Go PQ lab, GitHub Actions, external vectors or independent security review. Rust/WASM and cross-runtime PQ/vault not implemented. No publication or production claim.

## Historical v0.6 verification

# Verification report — v0.6.0

Linux x64, Node 24.11.1/OpenSSL 3.5.4, preinstalled TypeScript 5.8.3. Node 51/51 passed (43 baseline + 8 vault); Python 1/1 passed. Node 22.16.0: 43 pass, 8 PQ skips, 0 failures. Disposable vault demo: six controls passed. Tests include key rotation, migration, tenant and context mismatch, all record/snapshot field mutations, 16 MiB payload boundary, backup recovery, password re-protection, locking, KDF concurrency, independent native snapshot decoding, malformed authenticated state and key version cap. Native decoding is not external conformance testing. Existing crypto and PQ implementation retained, only vault exports added to index.

User-reported macOS arm64 v0.5 baseline: Node 24.24.0/OpenSSL 4.1.1, 43/43 Node tests, 9/9 PQ subset, 5 PQ demo checks, 6 AutoFix demo checks. Not a v0.6 macOS test.

Not verified: clean npm ci in Linux test environment (preinstalled dependency used), Go backend, GitHub CI, macOS/Windows v0.6, real MCP clients, independent security review or external conformance. No publication. Local vault is not a durable KMS, no automatic disk writes, no rollback protection, and no production claim. See docs/VAULT.md.

## Historical v0.5 verification

# Verification report — v0.5.0

Actual runs on Linux x64 with preinstalled TypeScript 5.8.3 (linked locally):

- Node 24.11.1 / OpenSSL 3.5.4: 43 passed, 0 failed, 0 skipped (34 retained and 9 new). Native ML-KEM, X25519, ML-DSA, hybrid round trips, both private components, context, field mutation, zero X25519 point, key serialization, wire decoding with separately assembled native operations, native signature verification and old-format rejection.
- Node 22.16.0 / OpenSSL 3.0.16: 35 passed, 0 failed, 8 skipped (native PQ unavailable). Explicit probe exits 2; legacy SDK still works.
- Python original inventory: 1 passed. AutoFix demo on Node 24: all six checks passed. PQ demo: all five checks passed. No private keys printed.
- PQ bench sample on Node 24, 4 KiB and 500 iterations per operation: seal 4171/s, open 5011/s, ML-DSA sign 945/s, verify 4722/s. Encoded envelope 7003 bytes; signature 3309 raw bytes. Not comparative or portable performance claims.
- Previous Go backend, scanner, MCP and AutoFix source retained. Original symmetric implementation unchanged (only added PQ re-exports).

Not verified: clean npm ci (registry DNS unavailable), macOS/Windows v0.5, real MCP clients, GitHub CI, Go backend, third-party interoperability, external known-answer vectors or independent security audit. The separately assembled wire test uses the same native backend and is not independent cryptographic conformance testing. No publication.

## Historical verification

# Verification report — v0.4.0

Linux x64, Node.js 22.16.0, preinstalled TypeScript 5.8.3. Actual runs:

- 34/34 Node tests passed (22 retained, 12 additional).
- 1/1 original Python test passed.
- Disposable AutoFix CLI demo: all six checks passed, including initial detection, read-only preview, explicitly approved apply, heuristic gate, byte-identical rollback, and redetection after rollback.
- General scanner labels test/example paths without suppressing findings. The original scanner fixture retains its expected findings.
- The Node crypto SDK and original Go backend are unchanged byte-for-byte.

Unverified: clean npm ci in this runtime, macOS/Windows v0.4, real TLS endpoint behavior, real MCP clients, Go PQ tests, GitHub CI, independent security audit. No publication. The AutoFix only supports a deliberately restricted TLS option change. It is not a general vulnerability repair system. See SECURITY.md for limitations.

## Historical v0.3 verification

# Verification report — v0.3.0

Linux x64 / Node.js 22.16.0. Tests executed with preinstalled TypeScript 5.8.3 linked into node_modules. The official registry metadata supplied the lockfile integrity; clean npm ci was not tested because registry DNS is unavailable in this runtime. No dependencies or node_modules are bundled in the ZIP.

- 22 Node tests pass: 14 retained baseline tests plus 8 AST tests (comments, multiline calls, alias handling, TSX, parse failure gate, mixed language framework profile, limit and no source execution).
- SDK and Go research files unchanged from v0.2.
- No independent security review, GitHub CI run, macOS v0.3 verification or live MCP client verification. No semantic analysis; findings remain heuristic. No npm/GitHub publication.

## Historical v0.2 verification

# Verification report — v0.2.0

Executed locally on Linux x64, Node v22.16.0, Python 3.13.5.

- Node test runner: 14 passed, 0 failed. Covers symmetric encryption, key serialization, wrong-key/context rejection, mutation, format and size checks, SHA3 known answer, scrypt verification and resource cap, scanner exclusions and gates, CLI and MCP stdio subprocess.
- Original Python inventory: 1 test passed.
- Local npm tarball installed into a separate temporary project offline; package import, encryption round-trip and installed CLI version passed.
- Demo scan: 4 high, 1 medium, 2 info heuristic matches on intentionally unsafe synthetic fixture. No real vulnerability claim.
- Demo encryption, wrong-context rejection and password verification executed successfully.
- One benchmark sample: 25,561 AES-GCM seal+open round trips/s for 4 KiB, 1,000 iterations after 100 warmups; scrypt hash 333 ms, verify 325 ms. Environment-specific, not comparative performance or security proof.

Not executed: Go 1.27.5 tests (only Go 1.23.2 available, toolchain download unavailable), GitHub Actions, independent cryptographic conformance/audit, TypeScript compilation, real MCP client interoperability, macOS/Windows runs. Node SDK has no PQ implementation. Scanner is heuristic, not a verified vulnerability detector. No live deployment, package publication or GitHub repository created.
