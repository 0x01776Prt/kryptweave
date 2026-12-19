# VERITAS — v0.23 experimental application verification

A passing library test is not a passing application test. VERITAS extends CONTRACT to explicit trusted asynchronous synthetic application adapters. It does not discover or execute application code through MCP, `check`, `verify` or `protect`.

## Run the independent native Node Crypto fixture

```sh
./kryptweave veritas-demo
./kryptweave veritas-demo --defect=plaintext
./kryptweave veritas-demo --defect=tenant
./kryptweave veritas-demo --defect=rotation
./kryptweave veritas-demo --defect=backup
./kryptweave veritas-demo --defect=context
./kryptweave veritas-demo --defect=volatile
```

The demo is an actual small file-backed test application using native AES-GCM, not the KryptWeave encryption SDK. It uses temporary synthetic keys and records, including plaintext synthetic key files. **Never deploy the demo or use real data.** The first command should exit 0; each defect should exit 2. Defects are confined to the built-in demonstration. No target source edits. Temporary state is removed on normal completion; process termination or a hostile adapter can interfere with cleanup.

## Use your existing application

1. Create a dedicated synthetic test project and `kryptweave.contract.json` using the existing `contract` command. Add the optional lifecycle claims you intend to verify (see CONTRACT.md). All four core IDs are mandatory. A core-only contract tests only the four core claims.
2. Write a reviewed `.mjs` adapter within the project exporting `async function handle(request)`. Bridge it to your existing **test-only** application functions. No production services or configuration. `src/veritas-demo-app.mjs` is the complete protocol example (uses relative helper imports in the KryptWeave source; not a standalone production adapter).
3. Explicitly authorize execution:

```sh
./kryptweave veritas /path/to/test-project --adapter=tests/adapter.mjs --allow-exec
```

The contract file contains only claim declarations. The adapter entry must be a regular single-link `.mjs` inside the project with no symlink path aliases; this is a guard against mistakes, not an adversarial filesystem boundary. A fresh Node process imports the adapter per operation; no persistent in-memory state crosses operations. The adapter gets `{op, state, args, variant}`; `state` is a new synthetic workspace for each claim, `variant` is `none` for ordinary external VERITAS runs. The separate Sovereign IMMUNE campaign may supply a documented synthetic defect variant to a deliberately variant-aware test adapter; never change real application behavior based on this field. See [SOVEREIGN](SOVEREIGN.md). No other environment variables are inherited deliberately; the subprocess gets a temporary HOME/TMPDIR and LANG. It can still access any OS resource allowed to the current user. Each invocation has a 5-second direct-child timeout, 256 KiB stdout/stderr buffer cap, and the run has a 120-second scheduling budget and 100-call limit. Descendants may outlive the worker. No container, permissions isolation, network enforcement, or protection against a dishonest adapter. Use an externally isolated machine/container with no credentials for anything beyond your own reviewed fixture. Stdout/stderr are reserved for the internal response; avoid logging in adapters. Operational exceptions must throw, not return a false rejection.

| Operation | Args | Return |
| --- | --- | --- |
| seal | bytes, key (canonical base64), context (string) | nonempty canonical base64 envelope |
| open | bytes, key (canonical base64), context | canonical base64 plaintext or null on explicit expected rejection |
| put | tenant, record, value (synthetic UTF-8 string) | positive integer key version |
| get | tenant, record | exact stored string or null on expected absent/denied record |
| rotate | none | new positive integer version |
| backup | destination (fresh absolute scratch path) | true on completion |
| restore | source (absolute scratch backup path), state in request is fresh destination | true on completion |

All persistent test records must be in `state/records` as flat regular single-link files for plaintext inspection; 64 files, 256 KiB each, 1 MiB aggregate. Other state (e.g. synthetic key ring) may be under `state`. Unsupported storage layouts are errors for that claim, not a pass. This adapter protocol does not enforce authorization for you. The tenant field represents a synthetic authenticated principal, not a credential or proof that your real application authenticates tenants.

## Evidence and limitations

| Claim | Observable scenario |
| --- | --- |
| four core claims | Existing CONTRACT positive/negative controls, across fresh adapter workers |
| plaintext_persistence | Write random synthetic canary, retrieve it, require nonempty declared record artifacts; scan raw UTF-8, base64 and hex canary in those files only |
| tenant_authorization | Other principal denied, original still readable, same record ID in two tenants remains distinct, third principal denied |
| restart_recovery | Put and get across fresh processes, repeat read in another process |
| key_rotation | Observe increasing version, write new record under reported version, both old and new values readable in fresh processes |
| backup_recovery | Write/read, backup into new scratch directory, remove original synthetic state, restore into a distinct fresh directory and read the value |

`VERIFIED` is scoped to the enumerated case; it is not a proof of correct cryptography, authentication, actual key material rotation, comprehensive absence of plaintext, production storage, concurrency, or backup durability. A missing implementation or operational failure is ERROR; a violated assertion is FAILED; core controls can leave negatives UNVERIFIED. Gate is false unless all declared checks verify and the adapter entry digest is unchanged. An entry SHA-256 is not a signature, source tree digest or protection from imported dependency changes. Reports omit payloads, key values, paths and child exception text, but adapter code itself can exfiltrate data. No new MCP tool executes tests or reads reports. The separate [EVIDENCE](EVIDENCE.md) workflow binds reports to bounded source snapshots and compares regressions.
