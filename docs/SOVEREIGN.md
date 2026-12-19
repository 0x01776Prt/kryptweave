# SOVEREIGN / 0.30 experimental preview

Cryptographic assurance for **reviewed, synthetic test environments**. Not independently audited, not production-ready, and not a replacement for OpenSSL, a general SAST platform, a KMS, or an OS sandbox. No new wire formats or automatic migration. The separately downloadable Evolution v0.20 release is unchanged.

## Start here

```sh
./kryptweave check /path/to/synthetic-project
./kryptweave sovereign review /path/to/synthetic-project
./kryptweave agent-setup /path/to/synthetic-project
```

Review is read-only, and its `gate: false` deliberately never asserts verification. The CLI review commands exit 0 on successful report generation, not on security assurance. Local MCP `crypto_atlas` and `evolve_plan` add read-only discovery to the existing tools; no target execution is exposed. A real client must still be configured separately.

### Runtime & source review (SPECTRE / ATLAS)

```sh
./kryptweave spectre-demo > /tmp/kw-spectre-example.json
./kryptweave spectre-demo --repeat  # expected exit 2
./kryptweave atlas fixtures/demo --runtime=/tmp/kw-spectre-example.json
```

Choose a new output file instead of overwriting existing evidence; shell redirection is the caller's responsibility. The opt-in `createSpectre` adapter can be used in a synthetic application that already uses native Node AES-256-GCM, without replacing its encryption provider:

```js
import {createSpectre} from 'kryptweave/spectre';
import {randomBytes} from 'node:crypto';
const observer = createSpectre({maxOperations: 10000});
const key = randomBytes(32); // synthetic only
try {
  const nonce = randomBytes(12);
  const c = observer.createCipher(key, nonce);
  const encrypted = Buffer.concat([c.update('synthetic'), c.final()]);
  const tag = c.getAuthTag();
  const d = observer.createDecipher(key, nonce);
  d.setAuthTag(tag);
  const opened = Buffer.concat([d.update(encrypted), d.final()]);
  opened.fill(0);
  console.log(observer.report());
} finally {
  key.fill(0);
  observer.close();
}
```

Only 32-byte Buffer keys and 12-byte Buffer nonces are supported, with 16-byte tags. The caller remains responsible for AAD, ciphertext authentication and nonce generation. Repeated **encryption initialization** under the same key/nonce in this observer is blocked by default; decryption does not count as reuse. HMAC with a random per-observer key stores private ephemeral lookup tokens, never output. `close` clears the set and zeroes the HMAC key buffer; it is not a process-memory erasure guarantee. `blockReuse:false` observes without blocking and is only for deliberate synthetic controls; the gate still fails on observed reuse. No global hooks, no raw keys, nonce values, plaintext or exported fingerprints. A maximum of 100,000 valid-input initialization attempts per observer; exhausted budget fails closed. Neither completed operations nor uninstrumented calls are measured, and no cross-process/global nonce guarantee exists.

ATLAS creates graph nodes for files and algorithm candidates or unresolved families, edges for source-reference locations. It is not a call graph or proof of deployed dependencies. Optional Spectre JSON is strictly validated aggregate data, shown as **unverified and unbound** to the source; it does not upgrade any static reference into an observed call. No runtime CBOM schema conformance or network coverage is claimed.

### IMMUNE: test the tests

```sh
./kryptweave immune demo --only=context
./kryptweave immune demo
./kryptweave immune /path/to/synthetic-project --adapter=tests/crypto-adapter.mjs --allow-exec --only=rotation
```

A passing baseline is required. Each declared, selected defect variant gets a fresh VERITAS run. `DETECTED` requires a `FAILED` result for the specific expected claim, with no operational errors or changed adapter entry; `NOT_DETECTED` means that claim still verified; missing claim, baseline failure, errors or mismatched digests are `INCONCLUSIVE`. Any non-detection or inconclusive case blocks the campaign. This is variant-aware testing, not general AST mutation or side-channel measurement. A user adapter must deliberately implement the variant (`context`, `plaintext`, `tenant`, `rotation`, `backup`, `volatile`) in its **synthetic** implementation; an adapter ignoring variants will not get detection credit. This is not independent of the adapter and no automatic file edits occur in the engine. Full campaigns run many separate processes and may take minutes; each VERITAS run retains its own bounded worker budget. No background service.

### TWIN: rehearse away from the original

```sh
./kryptweave twin /path/to/committed-synthetic-project --adapter=tests/crypto-adapter.mjs --allow-exec
```

Copies bounded Git-visible regular files (tracked plus nonignored untracked) into a private temporary directory, verifies the byte/executable-mode tree digest, runs VERITAS in the copy, compares original and copied trees before/after, then cleans up the scratch directory. Git metadata, ignored dependencies and external resources are not copied; no packages installed. Files with links, path traversal, oversized files, unmerged entries or incomplete snapshots are refused. The copy is **not** an OS sandbox: reviewed adapter code can still read or write host resources, make network requests or spawn other processes. Never point it at a project containing real keys or customer data. Do not execute untrusted source. A before/after digest cannot detect transient changes. Failure to reproduce the environment blocks or errors, never grants verification.

### EVOLVE: migration review and proof of concept

```sh
./kryptweave evolve plan /path/to/synthetic-project
./kryptweave evolve demo
```

Review enumerates unresolved source candidates and six required evidence items per group: confirmed protocol/purpose, provider/peer compatibility, versioned format, historical verification/read, recovery/rollback and a reviewed test contract. It performs no substitution. The synthetic native RSA-2048/PSS SHA-256 to ML-DSA-65 signature rehearsal uses ephemeral keys and version-bound messages, verifies old and new signatures, rejects changed messages, unknown/wrong versions and disabled legacy verification. It does not create any public format, deploy PQ algorithms or claim security under a quantum attack. Native ML-DSA unavailable => `UNVERIFIED`, exit 2; no fallback. The old key is used for verification in the rehearsal only, not for continued new signing after transition.

### Combined local gate

```sh
./kryptweave evidence run /path/to/synthetic-project --adapter=tests/crypto-adapter.mjs --allow-exec --output=/path/outside/project/baseline.json
# Make reviewed changes, then rerun with a new candidate output path.
./kryptweave evidence run /path/to/synthetic-project --adapter=tests/crypto-adapter.mjs --allow-exec --output=/path/outside/project/current.json
./kryptweave sovereign gate /path/to/synthetic-project /path/outside/project/baseline.json /path/outside/project/current.json
```

Requires the same valid, Git-visible policy file checksum in both receipts, passing current static policy, compatible passing baseline/current receipts and current receipt matching the Git-visible source, selected engine and runtime. No network, automatic remediation, policy weakening, real key rotation, or deployment. Receipts remain unsigned and are not an independent attestation. Prior v0.24 receipts can be inspected, but comparison to a v0.30 receipt blocks (engine/version mismatch); create a newly reviewed baseline. Before/after snapshots do not capture ignored dependencies or runtime/environment changes outside their scope. The local gate is not tamper-proof; protect baseline storage and test code separately. A report digest is not proof of authenticity. The combined gate does not require IMMUNE, SPECTRE or TWIN reports: those are separate scoped controls.

## Developer acceptance

`npm run test:sovereign` executes focused unit and integration checks. `./kryptweave sovereign demo` runs the bundled six-variant campaign, native runtime positive/negative control and native signature rehearsal. Use supported Node 24+ for PQ; a missing provider blocks the demo. The full release regression gate now includes a fifteenth group, Sovereign acceptance, and remains required. Use `node tools/evidence-demo.mjs` for a separate cross-commit regression and `node tools/sovereign-demo.mjs` (also `npm run sovereign:demo`) for the full acceptance including a temporary Git project, TWIN, source regression and combined gate. No release tag, npm publication or signing occurs here.

Exit 0 = report generated (read-only review) or test gate passed; 1 = invalid arguments or operational failure; 2 = required verification gate blocked. These are bounded evidence signals, not a security score or certification. This candidate deliberately omits autonomous production actions, OS sandboxing, broad language/runtime interception, signed attestation, generalized program mutation, actual PQ protocol migration and independent comparative benchmarks.
