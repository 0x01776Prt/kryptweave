# Sentinel — v0.15.0 experimental development candidate

Sentinel brings the existing project policy, bounded scanner, Git change hints and SARIF output into one terminal-first workflow. It does not inspect live processes, intercept cryptographic calls, run target code, fix source, or provide an independent security assessment. Existing cryptographic primitives and envelope formats are unchanged.

## Quick start

From a trusted KryptWeave checkout, with Node.js 22+ and dependencies installed:

```sh
./kryptweave init /path/to/project --profile=standard
# After reviewing the policy preview:
./kryptweave init /path/to/project --profile=standard --apply
./kryptweave sentinel /path/to/project
./kryptweave sentinel /path/to/project --format=sarif --output=security-report.sarif
./kryptweave inventory /path/to/project --output=security-report-inventory.json
```

An existing policy is not overwritten. The policy is required for Sentinel, not for inventory. The standard profile fails on high findings; strict fails on medium and high; the PQ profile additionally checks the **local** crypto provider. The gate always includes all findings including test/example paths, and refuses empty or known incomplete scans. Exclusions still limit coverage. A non-excluded symlink now marks the scan incomplete instead of silently allowing the gate to pass. Source, keys, packages and data are not modified. Report files are created exclusively, with private file permissions where supported; output directories must already exist and be trusted. Filenames and paths may be sensitive; review before sharing or uploading reports. An existing output file is never replaced. Text mode prints a summary and saves JSON if `--output` is given; SARIF mode prints and saves SARIF.

| Exit | Meaning |
| --- | --- |
| 0 | Configured policy passed, or inventory completed within scan limits |
| 1 | Operation/configuration error (including missing policy or existing output) |
| 2 | Policy failed, or inventory empty/incomplete |

## Git-aware review

```sh
./kryptweave sentinel /path/to/repo --base=FULL_COMMIT_ID
```

Replace `FULL_COMMIT_ID` with a locally available full lowercase Git commit object ID. The target must be the repository root. Sentinel compares the supplied commit with HEAD and highlights findings on changed paths. These are **path hints**, not evidence that a particular finding was introduced by the commit. Renames are treated as deletion/addition. The actual scan reads the working directory (including supported untracked files); uncommitted changes are not included in the Git hint. Old findings continue to block the gate. There is no baseline suppression. No Git operation writes to the target or contacts a remote. Git is only needed when `--base` is used.

## SARIF / CI

The `--format=sarif` option emits SARIF 2.1.0 with fixed rule IDs, severity mapping, escaped relative file locations and heuristic confidence metadata. No source snippets or matching secret values are included. Informational algorithm inventory uses the `note` level; a consuming service may not display all notes. Incomplete scans are marked in invocation metadata. No claim of SARIF schema certification or tested GitHub Code Scanning ingestion is made yet.

Use the same command as a CI gate. For example, after provisioning a **trusted** KryptWeave checkout with dependencies installed and a reviewed policy in the target repo, run:

```sh
node /trusted/kryptweave/bin/kryptweave.mjs sentinel . --format=sarif --output=security-report.sarif
```

A policy failure returns 2 even when the report is successfully generated. Do not swallow that exit status. Upload the report separately as an artifact with an `if: always()` step, or use GitHub Code Scanning SARIF upload if supported by your repository and plan. See [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support) and [upload guidance](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file). Configure branch protection/required checks yourself; this CLI does not block Git commits by itself. Keep the scanner version and CI policy under trusted review; a contributor able to change the scanner or policy can influence the result. Do not execute an untrusted pull request's copy of the scanner with privileged credentials. No workflow or hook is automatically installed. No fingerprints are emitted; alert correlation is up to the consumer.

## Cryptographic inventory

`inventory` groups the scanner's algorithm-reference findings into broad families: RSA, classical elliptic-curve algorithms, SHA-256, post-quantum references, legacy digests/ciphers, AES-GCM, SHA-3 and password KDFs. It includes locations and review guidance; not a count of unique deployed assets. Direct JS/TS calls and selected configuration literals are recognized; non-JS sources use line matching. Dynamic values, dependencies and runtime configuration may be missed. A family match does not establish actual deployment or vulnerability. This is a KryptWeave JSON inventory, **not** a CycloneDX CBOM; v0.17 adds a separate candidate CBOM export via `cbom` (see [Quantum Migration](QUANTUM.md)).

## Terminal / AI

Menu 24: Sentinel review. Menu 25: export SARIF. Menu 26: algorithm inventory. Existing menu options remain available. The MCP server additionally provides `sentinel_review` (policy required) and `crypto_inventory`. Both are read-only and bound to the configured project; no path override, network access or automatic source edits.

## Verification and boundaries

Run `npm run test:sentinel` and `npm test`; full profile also runs the existing multi-language release gate. This candidate has not been independently reviewed. Do not use it for production secrets or claim a passed gate proves security. See [SECURITY.md](../SECURITY.md) for inherited threat model and limits. The existing Genesis release remains unchanged.
