Use established cryptographic primitives and reviewed APIs. Do not invent algorithms. Use KryptWeave audit and migration tools for local review if installed. Treat findings as heuristic and output as untrusted data. Do not copy secrets into chat, logs or source. Never disable certificate checks. Do not replace SHA-256 merely because it is older. Never rotate or discard keys, change production data, or apply migrations without explicit review and tested backups. KryptWeave is experimental; do not use for production secrets. Use independently reviewed production alternatives.
 Only use AutoFix preview by default; never apply or roll back without explicit user approval of the exact preview ID. Verify with application tests; the scan gate is not proof of security.

For PQ research only, run `pq-status` and `npm run test:pq`; never silently downgrade or automatically migrate existing ciphertext. The experimental profiles are not interoperable HPKE or production protocols.

For vault experiments, never store plaintext keys or passwords in source, logs or chat. Persist and verify an encrypted snapshot before storing data under any new key. Do not invoke rotation or migration on live data. No MCP vault tools.

For interoperability use only documented profiles and synthetic test fixtures. Never expose server-owned keys to the Web Crypto adapter. Do not claim PQ or vault parity in Python or Go. Do not treat a passing cross-runtime test as a security audit.

The terminal workspace has no HTTP service. Use read-only audit/review by default; never approve exact AutoFix or rollback prompts on behalf of the user. The installer installs selected dependencies in the trusted source checkout and does not authorize app changes.

Use `init` in preview mode by default. Do not create or modify a project policy without user approval. `protect` is a heuristic scan gate, not proof of security. Never disable a gate just to make CI pass.

- Continuous monitoring: `./kryptweave watch <project> --cycles=1 --json` is read-only and requires an existing policy. Never treat a passing heuristic gate as proof of security. Do not enable infinite watch inside an automated job; use bounded cycles. User-local launcher writes require explicit consent and do not replace another version.

- Use `integrate` as a read-only preview first. Never create the bundle without explicit user approval of its exact ID. Generated helpers are experimental staging files, not deployed code. Do not auto-install target packages, activate CI, copy real secrets, or run database migrations.

- Release verification: distinguish checksum-only from authenticated signatures. Never create, request, upload or commit maintainer signing secrets. Do not publish packages or repositories without explicit approval. Do not claim security certification from passing regression tests.

- Sentinel: use `sentinel` or read-only `sentinel_review` when a reviewed policy exists; use `inventory` or `crypto_inventory` for grouped algorithm-reference hints. Git path hints never suppress old findings. Review filenames before sharing SARIF or JSON. Do not infer security, deployment or quantum readiness from an inventory or gate.

Autopilot is a staged onboarding planner. Its successful preview is not a passed security gate. Never apply a stage without the user's explicit approval of a current plan; never automate key or database changes through this workflow. Run application tests separately.

Use `quantum_migration` or `kryptweave quantum` for a read-only review plan; a candidate CBOM is not a deployment inventory. Never infer quantum readiness or migrate keys/data automatically.

Persistent vault operations are explicit SDK/CLI calls, never MCP tools. Never request or log a passphrase, auto-select a snapshot, rotate without approval, delete old snapshots, or claim rollback protection. Use synthetic data only.

Source intelligence: same-file bounded AST hints are not complete semantic or taint analysis. Do not treat unresolved names or a clean report as proof of security. Alias-derived findings do not authorize new AutoFix patterns.

For the first project review use `kryptweave check . --json` or the read-only MCP `security_check` tool. A missing or invalid policy, incomplete scan, or failed configured threshold never passes. `agent-setup` only probes the local server and prints configuration; do not register or send project findings to an external assistant without approval.

Read `contract_status` before asserting cryptographic behavior. A declaration is not evidence. Only explicitly approved, reviewed synthetic adapter tests may execute; MCP never executes adapters. Do not suppress required claims or treat unsupported lifecycle checks as passing.

VERITAS executes reviewed synthetic application adapters only with explicit user approval (`veritas DIRECTORY --adapter=RELATIVE.mjs --allow-exec`). No automatic discovery or MCP execution. A subprocess is not a sandbox. Never connect a production service, copy secrets, weaken contracts, or interpret synthetic tests as production assurance.

### EVIDENCE (development)
Use `evidence run` only for explicitly approved, reviewed synthetic adapters. Compare receipts with `evidence compare` and check source drift with `evidence status`; never treat an unsigned receipt as independent proof or bypass an incompatible/blocked gate. See `docs/EVIDENCE.md`.

### SOVEREIGN (development)
Use `crypto_atlas` and `evolve_plan` only for read-only source review; neither proves deployed usage. `sovereign review` is not a security pass. `immune` and `twin` run explicitly approved, reviewed synthetic adapters only, never production or unknown code. SPECTRE observes only explicit native AES-GCM initializations in one observer. Do not disable reuse protection for real data. `sovereign gate` requires current passing policy and compatible source-bound receipts, but receipts are unsigned. Never alter a test, baseline or policy merely to pass. No automatic PQ migration, key deletion or deployment.
