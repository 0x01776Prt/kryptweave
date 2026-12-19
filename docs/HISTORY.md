# KryptWeave

**Build fast. Encrypt correctly. Evolve securely.**

Experimental developer-first crypto SDK, local audit CLI and read-only MCP server for AI-assisted development. KryptWeave wraps established primitives rather than inventing new ones. It is not audited or production-ready.

## v0.13 — Application integration wizard

Terminal option 22 or `integrate` detects framework hints and candidate sensitive fields in conventional Prisma schema paths, runs the existing read-only crypto scanner, and previews a framework-appropriate integration bundle. No source is executed. Explicit approval and an exact preview ID create a **new** `.kryptweave-integration/` directory; existing files are never overwritten. No packages, database rows, keys or existing application code are changed. No browser.

```sh
./kryptweave integrate .                   # JSON preview; detect stack from manifests
./kryptweave integrate . --stack=both      # override auto selection
./kryptweave integrate . --stack=both --apply --expect=PREVIEW_ID
npm run test:integration
npm run integration:demo                  # Full/Python installation or configured Python SDK
```

The preview ID must be copied from the matching preview; it is not a placeholder to run literally. Next.js/Express use the generated Node server adapter; FastAPI/Flask use the generated Python adapter. Both use existing experimental `kws1` symmetric encryption and a provisioned 32-byte key. The helpers do not provide authorization, rotation or database migration. Generated CI YAML is a template, not an activated workflow. The full release gate now includes the generated adapter cross-runtime test (13 groups). See [integration guide](INTEGRATION.md).

## v0.12 — Continuous protection, algorithm comparison and user-local CLI

The terminal workspace adds options 17–21. Existing SDK APIs, wire formats and installer profiles remain unchanged. No browser, daemon or telemetry.

```sh
./kryptweave init /path/to/project --profile=standard --apply
./kryptweave watch /path/to/project --interval=3
./kryptweave protect /path/to/project --watch --interval=5 --cycles=10 --stop-on-fail --json
./kryptweave compare
./kryptweave ai /path/to/project
./kryptweave install-global              # preview, no writes
./kryptweave install-global --apply      # optional user-local link
./kryptweave uninstall --apply           # remove this checkout's exact link only
```

Watch repeatedly runs the existing policy gate in the foreground; it reports changes in scan results rather than every filesystem edit. `--json` emits one JSON object per scan (JSON Lines). Stop with Ctrl+C or set `--cycles`. It never auto-fixes or executes target code. The algorithm comparison measures synthetic hash and signature operations separately; no security equivalence or ranking is claimed. AI setup outputs the existing read-only MCP configuration and usage instructions. The optional user-local launcher requires a supported Node on PATH and does not edit shell configuration. See [continuous protection](CONTINUOUS.md) for exit codes, PATH setup and limitations.

## v0.11 — Project onboarding and policy

Create a project-specific policy from the terminal without rewriting application code. Guided workspace options 14–16 provide setup, policy checking and CI instructions. Audit output in the workspace is human-readable; the CLI and report exports retain structured JSON.

```sh
./kryptweave init /path/to/project --profile=standard       # preview
./kryptweave init /path/to/project --profile=standard --apply
./kryptweave protect /path/to/project                     # policy gate
./kryptweave ci /path/to/project                          # CI instructions
```

Choose `standard`, `strict`, or `pq`. The latter requires native PQ in the CLI runtime, not in the target software. A policy is not a security certification. No existing policy is overwritten. See [project integration](PROJECT.md) for portable local npm packaging and CI usage.

## v0.10 — Terminal workspace

No HTTP server, browser UI, CDN, or telemetry. The former Studio UI is replaced with a single terminal workspace. Core, AST, AutoFix, PQ, vault and wire SDKs are retained. The Web Crypto adapter is still available as a library (not a browser requirement).

### Guided installation (macOS / Linux)

Extract the source ZIP to a new directory. From the extracted directory run:

```sh
bash install.sh
```

Select Core, Full, Core + Python, or Core + Go. The installer explains its actions and waits for approval. It installs pinned Node dependencies with lifecycle scripts disabled, runs selected checks, and opens the terminal workspace on the synthetic fixture. Full requires a working native PQ provider (Node 24 recommended), Python 3.10+ and Go; the root research module may download its specified toolchain. On macOS, missing Node/Python/Go can be installed through existing Homebrew after explicit confirmation. On Linux, missing runtimes are installed separately. No sudo or global npm package installation is used. Registry downloads are not offline; existing source checkout is trusted. The installer does not modify any target application or shell profile.

```sh
bash install.sh --profile=full --yes --no-menu # unattended installation (runtimes required)
bash install.sh --profile=core --dry-run       # plan only, no installation
./kryptweave menu ./fixtures/demo              # terminal workspace
./kryptweave menu /absolute/path/to/project    # existing project
./kryptweave review /absolute/path/to/project --output=new-report.json
./kryptweave doctor
./kryptweave lab bench
./kryptweave mcp-config /absolute/path/to/project
```

`review` emits scan + migration plan + gate + PQ status. Exit 2 means heuristic gate failed (or native PQ is unavailable for the PQ lab); 1 is a CLI operation error. Reports never overwrite existing files. AutoFix requires explicit approval; rollback restores the original unsafe setting. No automatic arbitrary app changes. Use the existing `audit`, `fix`, `verify`, `rollback`, `mcp` commands in scripts. Test and full verification menus require the source checkout. See [terminal guide](TERMINAL.md) and [verification](VERIFICATION.md).

Install the local package in another Node project (not yet published to npm):

```sh
npm install /absolute/path/to/kryptweave-v0.12
npx --no-install kryptweave audit . --fail-on=high
```

### Server-side SDK (ESM)

```js
import { generateKey, seal, open } from 'kryptweave';
const key = generateKey(); // demo only: persist a managed key across restarts in real applications
const context = 'tenant/42/customer/7/email'; // derived from trusted application state
const encrypted = seal('demo@example.invalid', { key, context });
const plaintext = open(encrypted, { key, context }).toString('utf8');
```

- AES-256-GCM authenticated encryption, random 96-bit nonce, fixed 128-bit tag, context as AAD; symmetric envelope `kws1`.
- SHA3-256 for general-purpose hashing, not passwords or authentication.
- Async scrypt password storage: N=131072, r=8, p=1, random salt, constant-time comparison; deliberately fixed versioned parameters. Argon2id remains preferred when a suitable implementation is available. Apply authentication rate limits and handle busy errors separately from invalid passwords.
- Explicit secret key import/export. Optional experimental local vault below; no automatic persistence or KMS. Never embed secret keys in frontend code.
- Node server SDK with TypeScript declarations. See the separate experimental Python, Go and Web Crypto adapters below.

## Universal SDK (v0.7)

Encrypt in Node.js, decrypt in Python, Go or Web Crypto (and vice versa) using the same `kws1` format, trusted context and securely managed key. Node and Python also share `kwp1` password records and SHA3-256. PQ and vault remain Node-only; the original Go research prototype is separate.

| Runtime | Symmetric encryption | Hash / password |
|---|---|---|
| Node / TypeScript | `kws1` | SHA3-256 / `kwp1` |
| Python | `kws1` | SHA3-256 / `kwp1` |
| Go | `kws1` | not implemented |
| Web Crypto | `kws1` | not implemented |

```sh
python3 -m venv .venv
.venv/bin/python -m pip install ./sdk/python
.venv/bin/python -m unittest discover -s sdk/python/tests -v
(cd sdk/go && go test ./...)
.venv/bin/python tools/interop.py
```

The shared test harness exercises 48 randomized cross-runtime envelope round trips and two cross-runtime password verifications. Browser adapter tested under Node Web Crypto only. Never expose server keys to client code. See [integration guide and security boundaries](INTEROP.md). Rust and WASM deferred.

## Post-Quantum Lab (Node.js 24.7+ with native provider)

```sh
node bin/kryptweave.mjs pq-status
npm run test:pq
npm run pq:demo
npm run pq:bench
```

`generatePQKeys`, `pqSeal`, `pqOpen` provide experimental hybrid recipient encryption with native ML-KEM-768, X25519, the X-Wing draft combiner, HKDF-SHA384 and AES-256-GCM. `generatePQSigningKeys`, `pqSign`, `pqVerify` use native ML-DSA-65 and bind an explicit application context. Separate encryption and signing keys; no fallback. The `kwq1` and `kwd1` formats are research designs, not standardized HPKE or signature containers. Node 22 still runs the original SDK, scanner and AutoFix; the PQ demo and explicit PQ tests fail closed without a provider. Read [PQ profile specification](PQ.md) for API, format and limitations. Not production-ready.

## AI Guard

```sh
node bin/kryptweave.mjs audit fixtures/demo --fail-on=high
node bin/kryptweave.mjs fix fixtures/demo --dry-run
```

11 heuristic rules report file, line, severity and recommendation, without echoing matched source or secret values. JS/TS/JSX/TSX use the pinned TypeScript 5.8.3 syntax parser (no code execution or module resolution), with column numbers, multiline checks and limited named crypto import aliases. Other languages retain line matching. Parse failures fall back to line matching and mark scans incomplete (CI gate fails). Root package.json dependencies provide a manifest-only framework profile. The general scanner has no semantic type analysis, scope resolution or dataflow; coverage varies by language and rule. SHA-256/RSA are inventory items rather than automatic vulnerabilities. `fix --dry-run` without a file prints recommendations. With `--file`, it previews the narrow AutoFix rule described below. Neither mode writes. Test/example path hints are informational; all findings count toward the gate. Exits: 0 = selected gate passed, 1 = invocation failure, 2 = gate blocked or scan truncated. Default threshold is `none`; use `--fail-on=high` in CI. A clean scan does not prove security. Filenames and line numbers are still sensitive; keep reports local unless authorized.

## AutoFix (experimental, explicit single-file approval)

Run `npm run autofix:demo` for a disposable synthetic demonstration. For a trusted local source checkout, with a clean Git tree or backup:

```sh
node bin/kryptweave.mjs fix /path/to/project --dry-run --file=src/client.ts
# Review the JSON edits and copy the exact id from the preview.
node bin/kryptweave.mjs fix /path/to/project --apply --file=src/client.ts --expect=PREVIEW_ID
node bin/kryptweave.mjs verify /path/to/project
# Run your own application tests, including certificate validation.
node bin/kryptweave.mjs rollback /path/to/project --file=src/client.ts --expect=PREVIEW_ID
```

Only KW010 is eligible: top-level construction of a directly named imported `Agent` from `node:https`, with exactly one literal `rejectUnauthorized: false` option. The narrow patch uses a virtual single-file TypeScript binding check. Other patterns, including generic objects, spreads, nested declarations, CJS, arbitrary options, hashes, nonces, keys and passwords, remain manual. Restoring validation can break connections to untrusted certificates; configure trusted CAs, never bypass validation. `verify` repeats the heuristic scan with a default high-severity gate; it does not run your code, validate TLS on the network, or certify security.

The preview ID binds root, file, source hash and exact edits. Applying requires that ID; stale source is refused. A private `.kryptweave/` journal stores only the hashes, relative path and literal offsets (not full source), then a same-directory temporary file is renamed over the source. Rollback requires the exact patched bytes and reproduces the original bytes; subsequent edits are never intentionally overwritten. Journal IDs are single-use; keep them until you have validated recovery. After a failed/interrupted apply, inspect the file hashes and journal manually; there is no automatic crash recovery. Do not remove the journal blindly. Ordinary permission bits are preserved, not extended attributes or ACLs. Use only ordinary files in a stable, trusted checkout with no concurrent writers; no adversarial filesystem or power-loss guarantees. Back up before applying. Do not run as root or on production code/data. See SECURITY.md.

## MCP for coding assistants

Local stdio, targeting MCP protocol revision 2025-11-25. Configure an MCP-capable client with its equivalent of:

```json
{"mcpServers":{"kryptweave":{"command":"node","args":["/absolute/path/to/kryptweave-v0.12/bin/kryptweave.mjs","mcp","/absolute/path/to/your/project"]}}}
```

Tools: `audit_crypto`, `generate_migration`, `list_crypto_rules`. Project root is fixed at startup; no path arguments or write tools. Client configuration differs by product; no live client integration has been verified. Only run against a trusted, stable local checkout and in a restricted OS account/sandbox as appropriate.

## CI

GitHub Actions is configured for Node tests and the original Go/Python tests. Copy `docs/consumer-ci.yml` into a consuming repository's `.github/workflows/` after installing the local SDK and committing a lockfile. Workflow has not been executed on GitHub.

## Original research backend (preserved)

The Go 1.27.5 prototype at the repository root retains its `kw1` recipient-encryption format, via `crypto/hpke` X-Wing (ML-KEM-768 + X25519). It is distinct from the Node `kws1` symmetric format; the Node PQ SDK now implements separate experimental `kwq1` and `kwd1` profiles. No fallback between these formats. The original Python inventory remains in `tools/`.

```sh
go test ./...
go run ./cmd/demo
python3 -m unittest discover -s tools -p 'test_*.py'
```

Go tests require the specified toolchain; its API and interoperability have not been verified in the available environment. See `SECURITY.md` and `docs/FORMAT.md`.

## Local Key Vault (v0.6)

```js
import { createVault, unlockVault } from 'kryptweave';
const vault = createVault({ tenant: 'demo-shop' });
const options = { context: 'customer/42/email' };
// backupPassphrase must come from a separate trusted secret store.
const backup = await vault.snapshot(backupPassphrase);
// Persist & verify backup before storing any encrypted records.
const encrypted = vault.encrypt('demo@example.invalid', options);
vault.rotate();
const rotatedBackup = await vault.snapshot(backupPassphrase);
// Persist & verify rotatedBackup before writing records under the new key.
const migrated = vault.reencrypt(encrypted, options);
vault.lock();
const restored = await unlockVault(rotatedBackup, { tenant: 'demo-shop', password: backupPassphrase });
console.log(restored.decrypt(migrated, options).toString()); // synthetic only
```

Versioned symmetric keys, encrypted snapshots, explicit rotation and record migration, tenant/vault/context binding, and lock/recovery. No automatic persistence, revocation, external rollback protection or PQ key custody. Run `npm run vault:demo` and `npm run test:vault`. See [VAULT.md](VAULT.md) for format and critical persistence requirements. Experimental only.

## Roadmap

- General semantic scope and data-flow analysis, SARIF reports, policy files and expanded reviewed patch coverage.
- Independent vectors and review of both PQ backends; cross-language SDKs and optional hybrid signature profile.
- Durable transactional key management, PQ key custody, external rollback protection and KMS integration.
- Official MCP SDK migration and client integration tests, Windows/macOS CI verification.

See `docs/VERIFICATION.md` for actual test and benchmark status. Package is private until release/name/license approval. Module path remains a placeholder. No security guarantee or compliance certification is claimed.

## References

- Node crypto: https://nodejs.org/docs/latest-v22.x/api/crypto.html
- OWASP password storage: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- MCP protocol: https://modelcontextprotocol.io/specification/2025-11-25
- NIST FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- HPKE: https://www.rfc-editor.org/rfc/rfc9180.html
