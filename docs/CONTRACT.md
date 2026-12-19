# CONTRACT / Cryptographic assurance (v0.22 experimental)

A green source scan is not behavior evidence. A contract is a small, versioned, declarative JSON file, not a new cryptographic algorithm or an executable test script.

## Try the difference without installing a new encryption library

From a trusted KryptWeave checkout with dependencies installed:

```sh
./kryptweave contract-demo
./kryptweave contract-demo --omit-context
```

Both commands execute actual synthetic AES-256-GCM operations via native `node:crypto`. The second deliberately uses a fixed context instead of binding the supplied context. It should fail the wrong-context claim and exit 2. Neither command tests your application's code or touches data on disk. No real keys are accepted. This is a positive/negative control, not a benchmark against OpenSSL or a security certificate.

## Declare requirements

```sh
./kryptweave contract /path/to/project --init
./kryptweave contract /path/to/project --init --apply
./kryptweave contract /path/to/project
```

The first command previews a template. The second creates `kryptweave.contract.json` exclusively (mode 0600 on POSIX) and never replaces an existing file. The third reads declaration status only (exit 2 for missing or valid-but-unverified, 1 for invalid or operation errors). Preview/create returning 0 denotes a successful operation, not verification. File contents are JSON, no commands or executable references. All four core IDs are mandatory and unique; optional lifecycle IDs may be added. Only literal ASCII schema/claim tokens are accepted, with JSON whitespace and either property order; duplicate keys, unknown fields, escaped spellings, linked files and files larger than 4096 bytes are rejected. The SHA-256 digest identifies the canonical normalized declaration (fixed claim order), not source code or a signature.

```json
{
  "schema": "kw-contract-v1",
  "claims": ["round_trip", "wrong_key_rejection", "wrong_context_rejection", "tamper_rejection", "key_rotation"]
}
```

## Verify an existing provider adapter

Use a reviewed local installation of KryptWeave as a dev dependency. In an isolated test suite you can import `verifyContract` from `kryptweave/contract` and pass explicit callbacks around your existing encryption/decryption functions. No requirement to switch to KryptWeave's encryption SDK. Do not pass a production adapter that ignores the injected test key or connects to external services.

```js
import { readContract, verifyContract } from 'kryptweave/contract';
// Your reviewed SYNTHETIC test-only adapter, supplied by your own test harness:
import { adapter } from './test-crypto-adapter.mjs';
const result = verifyContract(readContract('.'), adapter);
console.log(JSON.stringify(result, null, 2));
if (!result.gate) process.exitCode = 2;
```

`adapter.seal(bytes, {key, context})` returns an opaque nonempty `Uint8Array` envelope of at most 65536 bytes. `adapter.open(envelope, {key, context})` returns the plaintext bytes or **null** for explicit expected authentication/rejection. Operational errors must throw; never turn every exception into a rejection. Both functions must be synchronous. Every input is copied; keys and payloads are synthetic and the report contains no raw key, envelope, plaintext, context or exception text. The caller controls adapter code; the harness cannot prevent a dishonest or hostile adapter from lying, printing, accessing files or making requests. It is not a sandbox or independent verifier of arbitrary application code. Do not import untrusted adapters.

| Claim | Executed cases |
| --- | --- |
| round_trip | Random synthetic text, empty bytes, fixed binary bytes |
| wrong_key_rejection | One bit-flipped key, positive controls before/after |
| wrong_context_rejection | One distinct context, positive controls before/after |
| tamper_rejection | One-bit changes at up to three distinct envelope offsets, positive controls before/after |
| plaintext_persistence, tenant_authorization, restart_recovery, key_rotation, backup_recovery | UNVERIFIED; application lifecycle adapters not implemented |

`VERIFIED` means every specified case passed for this adapter in this run. `FAILED` is an observed mismatch or accepted negative input. `ERROR` is an unexpected exception, invalid output or failed negative-test positive control. `UNVERIFIED` means a prerequisite failed or no supported test exists. An error takes precedence if both failures and errors occur in a claim; counts of executed/passed cases remain visible. All claims must be verified for the report gate to pass. Reports are unsigned, not bound to a source revision, and not protected against tampering, replay or a dishonest adapter. A test run cannot prove general cryptographic security, absence of nonce reuse, correct key management, or application-wide tenant isolation.

The existing `verify` CLI remains a static scan alias and `protect` remains the existing policy gate; neither implies contract verification. Read-only MCP `contract_status` reports declaration status without executing the application or accepting paths from the caller. Contract verification is intentionally a separate explicit test step, not silently folded into an existing green CI badge. No automatic remediations or production key operations. See SECURITY.md.
