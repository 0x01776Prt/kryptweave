# Quantum Migration & candidate CBOM — v0.17.0

The terminal-first migration planner groups bounded heuristic source inventory into review priorities. It never modifies algorithms, keys, source, stored data, policies or dependencies, and does not require a local PQ provider. Review order is not an assessment of business risk or quantum readiness. Use the system owner's actual retention, interoperability, threat model and deployment information to prioritize a real transition.

```sh
./kryptweave quantum /path/to/project
./kryptweave quantum /path/to/project --json --output=quantum-plan.json
./kryptweave cbom /path/to/project --output=crypto-candidates.cdx.json
npm run test:quantum
```

Menu 28 shows a migration plan; menu 29 exports a candidate CBOM to a new file. MCP `quantum_migration` returns a read-only plan for the configured project, without path overrides or export writes. No policy file is required for these inventory operations.

## Review ordering

1. Classical public-key family references: determine signature/key-establishment usage, protocol, dependencies, retention and actual key parameters. Plan protocol-specific PQ migration with reviewed providers.
2. Legacy algorithm references: distinguish security uses from non-security uses and preserve recovery of existing data.
3. PQ and password-KDF references: verify provider, algorithm variant and parameters; a PQ reference alone is not deployment evidence.
4. SHA-256, SHA-3 and AES-GCM: review their context and key/nonce management where relevant; do not replace blindly.

The JSON plan retains rule IDs, relative file paths, line hints and recognized algorithm labels. Labels are a fixed allowlist derived from selected JavaScript/TypeScript AST calls and configuration literals. Distinct recognized labels on the same line are retained; counts are still rule/line matches, not asset or call counts. Type/semantic binding is not established. The scanner may conflate contexts and miss aliases, algorithms, dependencies or runtime configuration. Text-matched languages retain broad family hints, not exact algorithm candidates.

## CycloneDX 1.6 candidate export

The export uses CycloneDX 1.6 JSON fields for cryptographic algorithm components and file-level evidence occurrences. All entries are explicitly marked heuristic and deployment-unverified. No inferred key sizes, security categories, certificates, protocol relationships, actual deployment or key material are asserted. Family-only hints (including ambiguous JWT aliases and non-AST matches) are counted in metadata and retained in the separate migration plan, not fabricated into concrete components. The unresolved count is per grouped rule/line without recognized labels, not a count of every unrecognized call. A zero-component export does not mean the application uses no cryptography. This is a candidate CBOM, not a complete inventory or certified conformance result; independently validate against the official schema before consuming it in a compliance pipeline.

Both commands return 0 for a nonempty bounded scan without known truncation, 2 for an empty or incomplete scan, and 1 for an operation error. Exit 0 is not security clearance. Reports can expose filenames; review before sharing. Output files are exclusively created and never overwritten. The same trusted stable-directory limits as Sentinel apply.

References: [CycloneDX 1.6 schema](https://github.com/CycloneDX/specification/blob/master/schema/bom-1.6.schema.json), [NIST NCCoE migration to PQC](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/).
