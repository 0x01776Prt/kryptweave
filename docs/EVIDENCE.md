# EVIDENCE — v0.24 development candidate

An unsigned local receipt connects an explicitly authorized VERITAS test run to the source snapshot observed immediately before and after execution. It is not a signature, proof of origin, or production security attestation.

## Try the complete regression workflow

```sh
node tools/evidence-demo.mjs
```

The demo creates a new synthetic Git repository in a temporary directory, uses a native Node Crypto fixture derived from the VERITAS sample, captures a passing baseline, commits a deliberately context-blind application change without editing the adapter, and captures the failing candidate. It prints the retained temporary directory containing `baseline.json` and `candidate.json`. A successful demonstration exits 0 because it detected the intentionally failing candidate; the actual `evidence compare` command exits 2 for that pair. Do not use the fixture in production.

## Existing application

Use a dedicated committed test repository and the reviewed adapter described in [VERITAS](VERITAS.md). Never execute an untrusted adapter or use credentials, live keys or data. Use an externally isolated environment when needed.

```sh
./kryptweave evidence run /path/to/test-repo --adapter=tests/adapter.mjs --allow-exec --output=/path/outside/test-repo/baseline.json
# Make a reviewed application change, keeping the contract and test adapter fixed.
./kryptweave evidence run /path/to/test-repo --adapter=tests/adapter.mjs --allow-exec --output=/path/outside/test-repo/candidate.json
./kryptweave evidence compare /path/outside/test-repo/baseline.json /path/outside/test-repo/candidate.json
./kryptweave evidence inspect /path/outside/test-repo/baseline.json
./kryptweave evidence status /path/to/test-repo /path/outside/test-repo/baseline.json
```

The output directory must already exist and the receipt must be a new file outside the test repository. The CLI does not write to the project itself; the trusted adapter executes with the current user's OS permissions. A receipt is emitted for a failed test gate too, provided the snapshots and receipt operations complete. No auto-execution through MCP or static commands. `status` and `inspect` never run an adapter. Exit 0 means the respective gate passed; 2 means blocked (including stale or incomparable receipts); 1 is an operational/configuration error, including malformed receipts.

## Scope and compatibility

Sovereign v0.30 receipts additionally record the policy file identity and whether it is valid, missing, ignored or invalid. Comparisons block changed policy identity; `sovereign gate` requires a valid Git-visible policy in both receipts. Older v0.24 receipts remain inspectable, not comparable to new receipts or current engine status.

- The SHA-256 worktree digest commits to sorted Git index-visible and nonignored untracked file names, executable bits and raw file content digests, not the Git index blob content. It includes the contract and adapter; no file content or per-file manifest is stored in the receipt. Bounds: 4096 files, 8 MiB per file, 64 MiB total; missing, linked, directory/submodule, conflicted or unreadable paths fail rather than silently disappearing. Git ignored files, external dependencies, Git metadata, and environment are not captured. A commit and worktree digest are separate fields, so a dirty checkout is not mislabeled as the committed tree. Before/after sampling cannot exclude transient modifications.
- A selected engine digest covers `contract.mjs`, `veritas.mjs`, `veritas-worker.mjs` and `evidence.mjs`, not the complete dependency graph, Node executable, or operating system. The exact observed Node/OpenSSL/platform/architecture labels are recorded.
- Comparisons require the same contract, adapter entry content/path, selected engine and runtime labels. Different application commits or worktree digests are allowed. A passing baseline and candidate are required for the comparison gate; any VERIFIED-to-FAILED/ERROR/UNVERIFIED transition is a regression. Changed adapter imports are not independently classified as test-harness changes; review the source diff and keep the harness fixed.
- `status` checks the current bounded source snapshot, selected engine and runtime against the receipt. It cannot establish evidence freshness or revalidate behavior without execution.
- Receipt body checksums detect accidental edits, not malicious fabrication. A writer can recompute the checksum. The format uses the original pretty JSON encoding and a SHA-256 of the compact JSON body; no signature, trusted timestamp, external log or replay protection. The local clock is not trusted. The trusted adapter can fabricate results; OS isolation is not supplied. No production security claim, no policy relaxation, no automatic remediation.

Keep evidence outside your repository; review metadata before sharing. The relative adapter path, Git commit and aggregate digests may reveal project information. This is a synthetic evidence workflow, not an independent audit.
