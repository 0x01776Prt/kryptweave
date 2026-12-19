<div align="center">

<img src=".github/assets/kryptweave-sovereign.svg" alt="KryptWeave / Sovereign — monochrome interrupted broadcast, cryptographic assurance" width="100%" />

# KRYPTWEAVE / SOVEREIGN

**Don't ask an AI whether the encryption is secure. Make the application prove its behavior.**

Local-first cryptographic assurance infrastructure for AI-assisted development.
Source intelligence · executable contracts · behavior verification · regression evidence · controlled failure testing · PQ migration rehearsals.

[![Sovereign](https://img.shields.io/badge/SOVEREIGN-v0.30.0-white?style=for-the-badge&labelColor=000000)](CHANGELOG.md)
[![License](https://img.shields.io/badge/LICENSE-MIT-white?style=for-the-badge&labelColor=000000)](LICENSE)
[![Status](https://img.shields.io/badge/STATUS-EXPERIMENTAL-white?style=for-the-badge&labelColor=000000)](SECURITY.md)

[![CI](https://github.com/0x01776Prt/kryptweave/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/0x01776Prt/kryptweave/actions/workflows/ci.yml)
[![Node](https://img.shields.io/badge/Node.js-22%2B%20%7C%2024%20for%20PQ-404040?labelColor=151515)](#installation)
[![Platforms](https://img.shields.io/badge/CLI-macOS%20%2F%20Linux-404040?labelColor=151515)](#installation)
[![MCP](https://img.shields.io/badge/MCP-10%20read--only%20tools-404040?labelColor=151515)](#mcp-protocol-surface)

[Quick start](#quick-start) · [Sovereign workflow](#sovereign-workflow) · [Use cases](#use-cases) · [Architecture](#architecture) · [SDK](#cryptography-sdk) · [Evidence](#measured-not-marketed) · [Releases](https://github.com/0x01776Prt/kryptweave/releases) · [Security](SECURITY.md)

</div>

> [!IMPORTANT]
> **v0.30.0 experimental source preview.** Not independently audited. Not production-ready. Use synthetic data and reviewed local test adapters only. No real customer data, credentials, financial information or production keys. Separate worker processes and temporary copies are not OS sandboxes. Test receipts are unsigned and scoped; a passing gate is not a security certification. The GitHub Releases page is authoritative for published tags and artifacts.

## 00 / Read the source. Not the hype.

| **176 / 176** | **15 / 15** | **6 / 6** | **8 / 8** | **10** |
| :---: | :---: | :---: | :---: | :---: |
| Node tests passed on M3 | Local regression groups | Bundled defect variants detected | Native signature transition checks | Read-only MCP tools |

Local maintainer evidence: Node v24.24.0, OpenSSL 4.1.1, macOS arm64. Counts describe specific runs and bundled synthetic cases, not coverage of arbitrary applications. GitHub CI is a separate signal; the status badge tracks `main`. See [observed results](#measured-not-marketed) and [security boundaries](#what-this-project-deliberately-does-not-claim).

**The algorithm may be secure. The application still has to prove its behavior.**

<details>
<summary><b>Technical index / expand navigation</b></summary>

- [Sovereign workflow](#sovereign-workflow) / [Use cases](#use-cases) / [Engine reference](#sovereign-engine-reference) / [Evidence model](#evidence-model)
- [Why I built KryptWeave](#why-i-built-kryptweave)
- [What KryptWeave is](#what-kryptweave-is)
- [Quick start](#quick-start) / [installation](#installation) / [terminal workspace](#terminal-workspace)
- [AI-assisted workflow](#for-vibe-coders-and-ai-agents) / [MCP](#mcp-protocol-surface)
- [Cryptography SDK](#cryptography-sdk) / [wire formats](#wire-format-registry)
- [Post-quantum cryptography](#post-quantum-cryptography) / [hybrid construction](#hybrid-construction)
- [Key Vault and rotation](#key-vault-and-rotation) / [persistent storage](#persistent-vault-storage)
- [AutoFix and rollback](#autofix-rollback-and-automation)
- [Evolution](#evolution-from-crypto-calls-to-reviewable-decisions): [Sentinel](#sentinel--policy-and-evidence), [Autopilot](#autopilot--staged-integration), [Quantum / CBOM](#quantum--migration-and-candidate-cbom), [Firewall](#firewall--runtime-policy), [Intelligence](#source-intelligence--bounded-static-analysis)
- [Verification evidence](#measured-not-marketed) / [architecture](#architecture) / [security boundaries](#what-this-project-deliberately-does-not-claim)
- [Release integrity](#verification-and-release-integrity) / [roadmap](#public-development-roadmap) / [contributing](#contributing)

</details>

---

## Why I built KryptWeave

We somehow managed to turn building software into a conversation with a chatbot. Great. A developer can now build a SaaS in a weekend, deploy it on Monday, and give themselves a Chief Technology Officer title by Tuesday.

Ask where the encryption keys live, how passwords are stored, or what happens when a key needs rotating, and suddenly everyone has a meeting to attend.

That is the part I find interesting.

The software industry has become exceptionally good at generating code and remarkably comfortable with not understanding all of it. A green build, an impressive dashboard and a folder called `security` can apparently do wonders for confidence.

Unfortunately, cryptography does not care about your confidence.

A nonce does not become safe because an AI generated it. Base64 does not become encryption because it looks unreadable. A password does not become well protected because somebody put `SHA-256` in a function name. And a product does not become quantum-resistant because someone added the word *quantum* to a pitch deck.

I built KryptWeave because I wanted a different workflow: one where cryptographic choices are visible, testable and reviewable, rather than hidden behind a reassuring abstraction nobody has bothered to inspect.

I am not trying to declare RSA dead, replace every SHA-256 invocation, or invent a mysterious algorithm and call it unbreakable. That would be a rather efficient way to become part of the problem.

The goal is to make established cryptographic primitives easier to use correctly, expose questionable implementations, explore post-quantum migration and give developers and AI agents a common set of tools.

And yes, it runs in a terminal. Not everything needs a dashboard, a subscription and another password.

**The point is not to make developers feel secure. The point is to give them something concrete to examine.**

There is also a small industry of selling a security dashboard to the people who already have six security dashboards. I am not particularly interested in becoming number seven. A scanner should explain its findings, a policy should have a reproducible exit status, an SDK should document its wire format, and a migration should preserve the ability to recover data. None of those requirements becomes optional because the interface looks expensive.

The other temptation is to turn post-quantum cryptography into a marketing competition. Pick an impressive acronym, draw a padlock, say "future-proof" and quietly forget to document key distribution. No. The work is in the details: provider behavior, algorithm selection, context framing, interoperability, key custody, and what happens when something fails. If we cannot explain a boundary, we do not get to advertise it as protection.

**I would rather publish an explicit limitation than sell an imaginary guarantee.** The code is available for criticism. The format is documented. The test results have a provenance. A failure is not an insult to the project; it is useful information.

---

## What KryptWeave is

KryptWeave combines a cryptographic SDK, bounded source analysis, a policy engine and executable synthetic behavior verification in one terminal-first project. Sovereign adds regression receipts, controlled fault scenarios, explicit runtime observation and migration rehearsals. It complements native providers; adopting its encryption SDK is not a prerequisite for testing an application.

| Component | What it does |
| --- | --- |
| Crypto Core | Authenticated encryption, hashing and password derivation |
| Post-Quantum Lab | Experimental ML-KEM-768 + X25519 encryption and ML-DSA-65 signatures |
| Universal SDK | A shared symmetric wire format across Node.js, Python, Go and Web Crypto |
| AI Guard | AST-assisted discovery of potentially unsafe cryptographic usage |
| Policy Engine | Repeatable checks with automation-friendly exit codes |
| AutoFix & Rollback | Explicitly approved, narrowly scoped TLS fixes and reversal |
| Continuous Protection | Periodic, foreground, read-only policy checks |
| Local Vault | Experimental symmetric key ring, rotation and encrypted snapshots |
| Integration Wizard | Framework hints, candidate sensitive fields and staged SDK adapters |
| MCP | Project-scoped, read-only tools for compatible AI assistants |
| Sentinel | Git-aware full-project review and candidate SARIF reports |
| Autopilot | Separately approved policy and integration staging |
| Quantum Migration | Review priorities and candidate CycloneDX CBOM |
| Persistent Vault | Explicit encrypted POSIX snapshot files and verified rotation/backup |
| Crypto Firewall | Opt-in Node SDK runtime policy and role-bound keys |
| Source Intelligence | Bounded constant aliases and password-hash handle hints |
| Agent Ready | Unified local check and MCP registration preview |
| CONTRACT | Versioned declarative behavior requirements |
| VERITAS | Explicit asynchronous synthetic application verification |
| EVIDENCE | Unsigned source-bound test receipts and regression comparison |
| IMMUNE | Explicit variant-aware synthetic failure campaigns |
| SPECTRE | Opt-in native AES-GCM initialization observation and nonce-reuse rejection |
| ATLAS | Static source-reference graph and separately imported runtime aggregates |
| TWIN | Bounded Git-visible source copy and verification rehearsal |
| EVOLVE | Read-only migration plan and native signature-transition rehearsal |
| SOVEREIGN | Combined local policy, evidence and regression gate |
| Terminal Workspace | Interactive installation and 34 operational choices |
| Release Infrastructure | Regression checks, npm SBOM and artifact verification |

No mandatory cloud account. No external AI API. No browser-based management interface. No telemetry service. The installer may download dependencies and toolchains from configured registries.

## Quick start

Inspect the source before running the installer. For Sovereign, use the v0.30.0 tag **once it is published** (consult [Releases](https://github.com/0x01776Prt/kryptweave/releases)). Alternatively inspect `main` and check that its version is 0.30.0. Git and dependency downloads require network access unless cached.

```sh
git clone https://github.com/0x01776Prt/kryptweave.git
cd kryptweave
# If v0.30.0 is published, pin it:
git switch --detach v0.30.0
# Review SECURITY.md, the installer and source before executing.
bash install.sh --profile=full --yes --no-menu
./kryptweave --version
npm run sovereign:demo
```

The full profile requires native ML-KEM and ML-DSA support, Python and Go. Use Node 24 with working native PQ support. If you are reviewing an unpublished v0.30.0 source checkout, do not run the tag checkout command until the tag exists. The historical v0.20.0 tag does not contain Sovereign.

For a first read-only check on the deliberately unsafe bundled fixture:

```sh
./kryptweave check fixtures/demo
./kryptweave sovereign review fixtures/demo
./kryptweave agent-setup fixtures/demo
```

`check` should identify review blockers. `sovereign review` only generates a report and never asserts verified behavior. `agent-setup` probes the local MCP protocol and generates client configuration; it does not register with Claude or any other client automatically. To see a positive/negative behavior control:

```sh
./kryptweave contract-demo                  # expected exit 0
./kryptweave contract-demo --omit-context   # expected exit 2
```

The second command deliberately fails. That is the point. Both run on synthetic data via native Node Crypto, not the KryptWeave encryption SDK.

## Installation

### Interactive setup

On macOS or Linux, clone the current development branch and inspect the source before running it:

```sh
git clone --branch main --depth 1 https://github.com/0x01776Prt/kryptweave.git
cd kryptweave
bash install.sh
```

For a fixed published version, use the appropriate tag or asset on [GitHub Releases](https://github.com/0x01776Prt/kryptweave/releases). The historical [Evolution release archive](https://github.com/0x01776Prt/kryptweave/releases/tag/v0.20.0) contains v0.20, not Sovereign. [Genesis v0.14.0](https://github.com/0x01776Prt/kryptweave/releases/tag/v0.14.0) remains available for historical comparison. Verify the archive against a trusted checksum before extraction. The published manifest provides integrity checking, not publisher authentication.

The installer detects the platform, checks runtime requirements, installs the selected dependencies and executes the corresponding regression checks. After successful installation, it opens the terminal workspace.

```text
K R Y P T W E A V E  /  0.30.0

TERMINAL INSTALLER  •  EXPERIMENTAL

  1  Core — Node, CLI, audit, crypto, MCP, terminal
  2  Full — Core + native PQ + Python + Go + interop + release gate
  3  Core + Python SDK
  4  Core + Go SDK
  0  Exit

Select [0-4]:
```

| Requirement | Core | Full |
| --- | --- | --- |
| Node.js | 22+ | Native ML-KEM and ML-DSA capable runtime; Node 24 recommended |
| npm | Required | Required |
| Python | Not required | 3.10+ |
| Go | Not required | Compatible toolchain (see `go.mod` files) |
| OS | macOS / Linux | macOS / Linux |

Python dependencies are isolated in `.venv-kw`. Missing macOS runtimes can be installed through an existing Homebrew installation after separate explicit confirmation. Linux users install missing system runtimes with their preferred package manager. Windows installation is not supported in this preview.

### Unattended setup

For CI, automation and environments with the required runtimes already installed:

```sh
bash install.sh --profile=full --dry-run
bash install.sh --profile=full --yes --no-menu
./kryptweave doctor
```

`--yes` approves the selected dependency installation and checks, not modifications to a target application.

## Terminal workspace

```sh
./kryptweave
```

Or open a specific, trusted project directory:

```sh
./kryptweave menu /path/to/your/project
```

```text
K R Y P T W E A V E  /  0.30.0
TERMINAL WORKSPACE  •  EXPERIMENTAL

 01  Select project
 02  Audit + migration + security gate
 03  Quantum inventory & runtime
 04  AutoFix preview / approved apply
 05  Rollback by preview ID
 06  Crypto lab (synthetic)
 07  Vault lab (synthetic)
 08  Benchmark lab
 09  Export JSON report
 10  MCP configuration
 11  Node test suite
 12  Full release verification
 13  Runtime doctor
 14  Project setup / create policy
 15  Protect / check project policy
 16  CI integration
 17  Continuous protection (watch)
 18  Compare algorithms
 19  AI integration wizard
 20  Install user-local command
 21  Remove user-local command
 22  Application integration wizard
 23  Verify release artifact
 24  Sentinel / policy review
 25  Export SARIF report
 26  Cryptographic inventory
 27  Autopilot / staged onboarding
 28  Quantum migration plan
 29  Export candidate CBOM
 30  Persistent vault storage guide
 31  Runtime crypto policy guide
 32  Quick security check
 33  Agent setup / MCP probe
 34  Sovereign read-only review
 00  Exit
```

The default demo includes intentionally unsafe source examples. Finding issues in that fixture is expected. Enter `0` to leave the menu before entering shell commands.

### Use KryptWeave from any directory

```sh
./kryptweave install-global
./kryptweave install-global --apply
export PATH="$HOME/.local/bin:$PATH"

kryptweave --version
kryptweave doctor
```

The optional launcher creates a user-local link to the installed checkout. It does not use `sudo`, overwrite another installation or modify shell startup files. Keep the checkout in place. The PATH change shown above applies to the current terminal session.

See the [terminal guide](docs/TERMINAL.md) and [continuous checks guide](docs/CONTINUOUS.md).

## For vibe coders and AI agents

Vibe coding is not the problem. Treating a successful prompt as a security review is.

If an AI assistant can generate a hundred files before you finish your coffee, a manual security checklist that nobody runs is not much of a development strategy. KryptWeave provides a local, repeatable workflow alongside your coding assistant.

It does not require AI inference to perform its rule-based analysis, and it does not assume that generated code is safe.

### 1. Inspect the project

From the installed KryptWeave checkout:

```sh
./kryptweave audit /path/to/your/project
./kryptweave review /path/to/your/project --output=security-report.json
```

The JS/TS scanner uses the TypeScript AST, with marked heuristic analysis for other supported languages and parse failures. It looks for patterns such as:

| Rule | What to investigate |
| --- | --- |
| KW001 | Possible embedded encryption keys |
| KW002 | Fast hash functions used for password storage |
| KW003 | Potentially unsafe cipher modes |
| KW004 | Non-cryptographic randomness |
| KW005 | Legacy digest usage |
| KW006–KW008 | RSA, classical public-key and SHA-256 inventory |
| KW009 | Possible fixed nonces or IVs |
| KW010 | Possible disabled TLS certificate verification |
| KW011 | Post-quantum algorithm inventory |
| KW012 | AES-GCM inventory and nonce/key-management review |
| KW013 | SHA-3 inventory |
| KW014 | Password KDF inventory |

The demo intentionally produces findings. Inventory is not the same as a vulnerability: SHA-256 used for a general-purpose digest is not automatically a security defect.

### 2. Define a policy

```sh
./kryptweave init /path/to/your/project --profile=standard
./kryptweave init /path/to/your/project --profile=standard --apply
./kryptweave protect /path/to/your/project
```

| Profile | Gate behavior |
| --- | --- |
| `standard` | Fail on high-severity findings |
| `strict` | Fail on medium or high-severity findings |
| `pq` | Fail on high-severity findings or missing local native PQ support |

All profiles fail on known incomplete scans and scans with no supported source files. The PQ profile checks the CLI runtime, not the quantum resistance of the target application.

`init` creates a reviewed `kryptweave.policy.json`. It does not rewrite application code or install the SDK into the target project.

### 3. Keep checking while you build

```sh
./kryptweave watch /path/to/your/project --interval=3
```

Use `Ctrl+C` to stop. For finite, machine-readable checks:

```sh
./kryptweave protect /path/to/your/project \
  --watch --cycles=5 --interval=2 --stop-on-fail --json
```

The watcher repeats bounded source scans in the foreground. It is not a runtime firewall, a background daemon or an automatic remediation service.

### 4. Connect your coding assistant

```sh
./kryptweave agent-setup /path/to/your/project
```

This probes local MCP initialization, tool discovery and a rule call, then prints a project-scoped MCP configuration and suggested agent instructions. Configure the compatible MCP client yourself and review its data handling separately.

Suggested instruction for your coding agent:

> Audit the project's cryptographic implementation using KryptWeave. Identify likely problems with file and line references, distinguish algorithm inventory from actual misuse, and propose a migration plan. Do not invent cryptographic protocols, change keys, modify databases or apply patches without explicit approval. Report uncertainties and run relevant tests.

The MCP server is read-only. It exposes ten tools scoped to the directory selected at startup; it is not an operating-system sandbox or a remote code execution service.

### MCP protocol surface

| Tool | Output / contract |
| --- | --- |
| `audit_crypto` | Bounded heuristic findings for the configured project |
| `generate_migration` | Review recommendations derived from audit findings |
| `list_crypto_rules` | Fixed rule metadata, without regular-expression internals |
| `sentinel_review` | Full-project policy review; existing valid policy required |
| `crypto_inventory` | Algorithm-family inventory and source hints |
| `quantum_migration` | Review-ordered migration plan, not quantum-readiness certification |
| `security_check` | Prioritized source findings, coverage, policy blockers and next actions |
| `contract_status` | Contract declaration status; no execution or verification |
| `crypto_atlas` | Static crypto reference graph; no target execution |
| `evolve_plan` | Read-only migration evidence requirements |

Transport is local stdio with newline-delimited JSON-RPC 2.0. The implementation advertises MCP protocol version `2025-11-25`, requires initialization before tool calls, and rejects tool arguments that attempt to override the configured path. Compatibility with a particular agent must be tested separately. There are no key, vault, source-write, arbitrary-shell, or database tools. Read-only is a property of this tool surface, not a sandbox for hostile local filesystems.

<details>
<summary><b>Example agent configuration (inspect paths before use)</b></summary>

```json
{
  "mcpServers": {
    "kryptweave": {
      "command": "node",
      "args": [
        "/absolute/path/to/kryptweave/bin/kryptweave.mjs",
        "mcp",
        "/absolute/path/to/synthetic-project"
      ]
    }
  }
}
```

Use `./kryptweave agent-setup /absolute/path/to/synthetic-project` for the actual generated instructions. Client configuration conventions vary; a connected external AI assistant may process output outside the local machine. Review its data handling and never send sensitive paths or findings without authorization.

</details>

### 5. Integrate without blind rewrites

```sh
./kryptweave integrate /path/to/your/project
```

The wizard inspects conventional project manifests and Prisma schema paths to identify framework hints and candidate sensitive fields. It can stage Node.js and/or Python helpers in a new `.kryptweave-integration/` directory after explicit approval (menu option 22).

Examples of candidates include emails, phone numbers, identity fields, password hashes and access tokens. These names are hints, not proof of actual sensitive data.

It does **not** connect to databases, read customer records, replace existing application code, generate production keys or activate a CI workflow automatically.

See [application integration](docs/INTEGRATION.md).

## Sovereign workflow

The goal is not to replace OpenSSL, Node Crypto, libsodium, a production KMS or a general-purpose SAST platform. A provider implements cryptographic operations; a scanner identifies source patterns; a key manager governs key custody. Sovereign attempts a different, complementary job: make selected **application behaviors** executable, reviewable and comparable across source changes.

```mermaid
flowchart TD
    A[Reviewed synthetic project] --> B[check and sovereign review]
    B --> C[Reviewed policy and contract]
    C --> D[Explicit trusted adapter]
    D --> E[VERITAS baseline]
    E --> F[Unsigned EVIDENCE receipt]
    F --> G[Reviewed application change]
    G --> H[VERITAS candidate]
    H --> I[Compare receipts and current source]
    I --> J{SOVEREIGN gate}
    J -->|All required checks pass| K[Local gate passed]
    J -->|Regression or incomplete evidence| L[Blocked]
```

### One realistic failure

AES-GCM can be used with a valid 256-bit key and correct authentication tag while the surrounding application ignores the expected context. A round trip alone cannot distinguish that implementation from one which binds the intended tenant/record context as AAD. A subsequent change may preserve every ordinary functional test and still allow data to be opened under the wrong context.

KryptWeave's bundled acceptance harness uses native Node Crypto in a disposable Git project, records a passing baseline, introduces a deliberately context-blind source revision, and observes a failing candidate. The gate rejects it even though the encryption provider and contract remain unchanged. This is a synthetic test of context binding, not proof of authorization.

```json
{
  "baselineGate": true,
  "twin": { "gate": true, "sourceStable": true, "twinStable": true },
  "candidateGate": false,
  "regressions": ["wrong_context_rejection"],
  "comparisonGate": false,
  "combinedGate": false,
  "gate": true,
  "productionVerified": false
}
```

This is a selected excerpt from the recorded v0.30 local acceptance result (nested control reports omitted). The final `gate: true` is the **demonstration** passing its expectations, not the broken candidate passing a security gate.

## Use cases

These are intended uses in reviewed synthetic environments. No first-class adapter for a named commercial framework, live database or external KMS is implied. Build and review an explicit adapter for the behavior to be tested; unsupported claims remain unverified.

| Use case | What to exercise | Current boundary |
| --- | --- | --- |
| AI-assisted SaaS development | Scan generated code, keep a contract fixed, compare before/after receipts | Agent reviews are read-only; execution separately authorized |
| Multi-tenant e-commerce or CRM | Context binding, synthetic cross-principal record access, old/new record retrieval | No real authentication verification or production PII |
| Backend encrypted persistence | Inspect declared file-backed synthetic artifacts for a plaintext canary | No automatic Prisma, PostgreSQL or SQLite introspection |
| Password storage review | Detect candidate fast password hashes; review scrypt integration | No automatic migration of existing password records |
| Key lifecycle rehearsal | Historical records after reported key-version change; restart and backup recovery | Synthetic file-backed adapter; version is not key custody attestation |
| Crypto regression CI | Compare reviewed baseline/candidate and block drift | Protect the CI definition, baseline and adapter outside untrusted agent control |
| Native Node Crypto project | Test existing provider through explicit adapter, no SDK switch | Built-in example uses AES-GCM; no general external-provider test matrix |
| Nonce lifecycle | Observe repeated key/nonce pairs in one explicit SPECTRE observer | No cross-process history or global interception |
| Post-quantum migration planning | Inventory candidates; rehearse version-routed RSA-PSS to ML-DSA signatures | No live TLS migration, wire interoperability or automatic production migration |
| Security engineering education | Run known defects, inspect failed contracts and reproduce the outcome | Synthetic controls, not an independent benchmark or certification |
| Security review and procurement research | Inspect code, documented limits, evidence and provider assumptions | No compliance, FIPS validation or regulatory approval claim |

### For an application team

A practical pilot is a small disposable Node service using existing native crypto. Use only synthetic data. Start with `round_trip`, `wrong_key_rejection`, `wrong_context_rejection`, and `tamper_rejection`; add lifecycle claims only when the adapter implements them. Preserve the same reviewed test harness between source revisions. Retain receipts outside the target repository. Treat an unsupported storage layout as an error, not a successful encryption-at-rest audit.

### For a coding assistant

Give the agent a local project-scoped MCP connection using `agent-setup`, then have it read `security_check`, `contract_status`, `crypto_atlas` and `evolve_plan`. It should propose changes, not edit policy to obtain a green result. A human reviews the adapter and approves local test execution. Run `evidence compare` after changes; if any previously verified claim loses verification, investigate it before considering deployment.

## Sovereign engine reference

| Engine | Input | Output | Execution / authority |
| --- | --- | --- | --- |
| Agent Ready | Project root | Prioritized checks / local MCP probe | Read-only, except local protocol subprocess |
| CONTRACT | JSON declaration and explicit sync callbacks | `kw-contract-report-v1` | Synthetic caller-controlled adapter |
| VERITAS | Contract + explicit `.mjs` adapter | `kw-veritas-report-v1` | Fresh worker per operation, opt-in |
| EVIDENCE | Git-visible tree + VERITAS result | `kw-evidence-v1`, `kw-evidence-diff-v1` | Explicit execution; new receipt outside project |
| IMMUNE | Variant-aware synthetic adapter | `kw-immune-v1` | Controlled variant campaign, opt-in |
| SPECTRE | Explicit AES-GCM key and nonce buffers | `kw-spectre-v1` | Process-local observer, no global hooks |
| ATLAS | Static project + optional aggregate report | Static references and unbound runtime aggregate | Read-only |
| TWIN | Git-visible project + trusted adapter | Source/copy stability and behavior result | Private temporary copy, not sandbox |
| EVOLVE | Source inventory / bundled signature fixture | Review plan / `kw-evolve-rehearsal-v1` | No automatic application migration |
| SOVEREIGN | Current project, policy and compatible receipts | `kw-sovereign-gate-v1` | Local review gate; no deployment or edits |

### CONTRACT — declare before you claim

```sh
./kryptweave contract /path/to/synthetic-project --init
# Review the proposed declaration; create only when approved.
./kryptweave contract /path/to/synthetic-project --init --apply
./kryptweave contract /path/to/synthetic-project
```

Example declaration (`kryptweave.contract.json`):

```json
{
  "schema": "kw-contract-v1",
  "claims": [
    "round_trip", "wrong_key_rejection", "wrong_context_rejection",
    "tamper_rejection", "plaintext_persistence", "tenant_authorization",
    "restart_recovery", "key_rotation", "backup_recovery"
  ]
}
```

The four core IDs are mandatory. Lifecycle IDs are optional. Strict literal JSON tokens, uniqueness, a 4096-byte cap and exclusive creation avoid ambiguous declarations and accidental overwrites. The SHA-256 identity is over the normalized declaration, not a signature. Synchronous CONTRACT tests the four core claims; VERITAS handles the supported lifecycle cases. Reading a declaration does not verify it.

| Status | Meaning |
| --- | --- |
| `VERIFIED` | All specified synthetic cases for that claim passed |
| `FAILED` | A contract violation was observed |
| `UNVERIFIED` | Unsupported claim or unmet prerequisite; evidence insufficient |
| `ERROR` | Operational error, malformed response or failed control |

No unsupported check is silently treated as a success. Read [CONTRACT](docs/CONTRACT.md) for the API and positive/negative controls.

### VERITAS — test behavior outside the SDK

```sh
./kryptweave veritas-demo
./kryptweave veritas-demo --defect=rotation # expected exit 2
./kryptweave veritas /path/to/synthetic-project --adapter=tests/adapter.mjs --allow-exec
```

An application supplies a reviewed `.mjs` adapter exporting `async function handle(request)`. The request includes `op`, `state`, `args`, and `variant`. The state directory is fresh for each claim. Each operation gets a new Node process; normal external runs use variant `none`. No credentials or live infrastructure may be connected. The adapter must explicitly return `null` for expected rejection, not translate arbitrary exceptions into successful security checks.

| Operation | Inputs | Expected return |
| --- | --- | --- |
| `seal` | Canonical base64 bytes/key, context | Canonical base64 envelope |
| `open` | Canonical base64 bytes/key, context | Plaintext base64 or null on expected rejection |
| `put` | Synthetic tenant, record, value | Positive integer key version |
| `get` | Synthetic tenant, record | Original string or null for expected denial/absence |
| `rotate` | None | New positive integer version |
| `backup` | Fresh absolute scratch destination | true on completion |
| `restore` | Scratch source; fresh state destination | true on completion |

| Claim | Observable test |
| --- | --- |
| `round_trip` | Random text, empty and binary data |
| `wrong_key_rejection` | One bit-flipped synthetic key plus positive controls |
| `wrong_context_rejection` | Distinct supplied context plus positive controls |
| `tamper_rejection` | Up to three sampled envelope bit changes |
| `plaintext_persistence` | Nonempty declared record artifacts; scan raw/base64/hex canary |
| `tenant_authorization` | Synthetic distinct principals and same-record-ID isolation |
| `restart_recovery` | Repeated retrieval in fresh workers |
| `key_rotation` | Increased reported version; old/new values recoverable |
| `backup_recovery` | Remove original synthetic state, restore into fresh state, retrieve |

Execution limits: 5 seconds per direct child, 256 KiB stdout/stderr buffer, 100 calls and a 120-second scheduling budget per verification run. The records layout is flat regular single-link files under `state/records`, capped at 64 files, 256 KiB each and 1 MiB total. Environment inheritance is restricted, not a sandbox. Descendant processes can outlive a worker. No test establishes application-wide isolation, complete absence of plaintext or actual KMS key-material rotation. See [VERITAS protocol](docs/VERITAS.md) and the [bundled adapter](src/veritas-demo-app.mjs).

### EVIDENCE — bind observations to reviewed inputs

```sh
node tools/evidence-demo.mjs
```

For a dedicated committed synthetic test project with a valid policy, reviewed contract and adapter, choose an existing receipt directory **outside** the project. Create a new baseline; make a reviewed application change without changing the contract or test harness; then capture a new candidate:

```sh
P=/absolute/path/to/synthetic-project
R=/absolute/path/to/receipt-directory
./kryptweave evidence run "$P" --adapter=tests/adapter.mjs --allow-exec --output="$R/baseline.json"
# Make reviewed application changes; do not change policy, contract or test harness.
./kryptweave evidence run "$P" --adapter=tests/adapter.mjs --allow-exec --output="$R/candidate.json"
./kryptweave evidence inspect "$R/candidate.json"
./kryptweave evidence compare "$R/baseline.json" "$R/candidate.json"
./kryptweave evidence status "$P" "$R/candidate.json"
./kryptweave sovereign gate "$P" "$R/baseline.json" "$R/candidate.json"
```

Receipt files are created exclusively. A failed test can produce a receipt; do not discard it simply because the gate is false. Exit 0 means the applicable check passed (or a read-only report was generated); 1 means an invalid request/operational failure; 2 means a required gate was blocked. Read each command's contract rather than treating all CLI exit-0 results as verified security.

## Evidence model

The Git-visible worktree fingerprint hashes the concatenation of JSON lines, in sorted path order. Each line is the compact JSON array of relative filename, executable-mode boolean and SHA-256 digest of the raw bytes, followed by LF:

$$
D_{tree}=\operatorname{SHA256}\left(\mathop{\Vert}_{i=1}^{n}(\operatorname{JSON}([p_i,m_i,\operatorname{SHA256}(F_i)])\Vert\text{LF})\right)
$$

The commit identity is stored separately: a dirty checkout is not mislabeled as the committed tree. Bounds are 4096 files, 8 MiB per file, 64 MiB aggregate. The receipt also carries the canonical contract digest, adapter entry digest and path, policy state/raw digest, selected engine digest, runtime labels, before/after source observations and test outcomes. The selected engine covers `contract.mjs`, `veritas.mjs`, `veritas-worker.mjs` and `evidence.mjs`, not the complete toolchain. The receipt body checksum is SHA-256 of compact JSON; an attacker who can rewrite the receipt can recompute it.

A comparison requires matching scope, engine/version, contract, adapter entry, runtime and policy identity, stable observations and passing baseline/candidate results. A transition from VERIFIED to any other status is a regression. Source changes are allowed across runs; in-run snapshot drift blocks. The combined gate additionally requires current static policy success, matching valid Git-visible policy identities and current evidence matching the observed project. Older v0.24 receipts remain inspectable but cannot serve as comparable v0.30 baselines.

The receipt excludes ignored files, external dependencies, complete environment and transient modifications. Imported adapter code can change without changing the entry digest. Store baseline, contract and test harness in a separately reviewed trust boundary. A digest does not prove origin, time, independence, freshness or absence of malicious fabrication. See [EVIDENCE](docs/EVIDENCE.md).

### IMMUNE — test the tests

```sh
./kryptweave immune demo --only=context
./kryptweave immune demo
./kryptweave immune /path/to/synthetic-project --adapter=tests/adapter.mjs --allow-exec --only=rotation
```

| Variant | Expected violated claim |
| --- | --- |
| `context` | `wrong_context_rejection` |
| `plaintext` | `plaintext_persistence` |
| `tenant` | `tenant_authorization` |
| `rotation` | `key_rotation` |
| `backup` | `backup_recovery` |
| `volatile` | `restart_recovery` (may also violate other lifecycle claims) |

The normal baseline must pass. A variant receives detection credit only when the targeted claim is actually FAILED and comparison conditions are met. Errors, missing claims, mismatched digests or an invalid baseline are inconclusive, not detections. An adapter ignoring the variant will not receive detection credit. These are explicit adapter-defined defects; IMMUNE does not automatically mutate arbitrary code, perform side-channel tests or alter real keys.

### SPECTRE — observe native AES-GCM initialization

The API deliberately wraps a narrow native provider boundary. For a reviewed synthetic fixture installed with a local KryptWeave dev dependency:

```js
import { createSpectre } from 'kryptweave/spectre';
import { randomBytes } from 'node:crypto';
const observer = createSpectre({ maxOperations: 10000 });
const key = randomBytes(32);
try {
  const nonce = randomBytes(12);
  const c = observer.createCipher(key, nonce);
  const ciphertext = Buffer.concat([c.update('synthetic'), c.final()]);
  const tag = c.getAuthTag();
  const d = observer.createDecipher(key, nonce);
  d.setAuthTag(tag);
  const opened = Buffer.concat([d.update(ciphertext), d.final()]);
  opened.fill(0);
  console.log(observer.report());
} finally {
  key.fill(0);
  observer.close();
}
```

The observer indexes repeated encryption initialization using a private ephemeral HMAC-SHA256 token over a fixed domain separator, 32-byte key and 12-byte nonce. Repeated pair initialization is blocked by default. Decryption is not counted as nonce reuse. AES-GCM tag length is 16 bytes. No raw key, nonce, plaintext or lookup token is returned in reports. The caller remains responsible for AAD, nonce generation and authenticated completion. The maximum valid-input initialization budget is 100,000 per observer; exhausted budget blocks. Buffer clearing is not a process memory-erasure guarantee. Cross-process history is absent.

```sh
./kryptweave spectre-demo
./kryptweave spectre-demo --repeat # expected exit 2
```

### ATLAS — separate static references from observations

```sh
./kryptweave atlas fixtures/demo
# Choose a fresh output path; shell redirection is caller-controlled.
./kryptweave spectre-demo > /tmp/kw-spectre-example.json
./kryptweave atlas fixtures/demo --runtime=/tmp/kw-spectre-example.json
```

ATLAS nodes represent source files and algorithm candidates/families; edges represent reference locations. Imported aggregate SPECTRE reports are validated but not authenticated or bound to the source. They cannot transform a static hint into a verified deployed call. No full call graph, network tracing or runtime CBOM standard compliance is claimed.

### TWIN — rehearse a reviewed source copy

```sh
./kryptweave twin /path/to/synthetic-project --adapter=tests/adapter.mjs --allow-exec
```

TWIN copies bounded Git-visible regular files into a private temporary workspace, verifies byte and executable-mode integrity, runs VERITAS, checks original and copy stability, then cleans up. Ignored dependencies, Git metadata and external services are not copied. No packages are installed. Linked/oversized/incomplete source snapshots are refused. The copy is not a container, VM or permissions boundary. A trusted adapter can access host resources with the current user's permissions. Never execute untrusted code or point this at a real secret-bearing repository.

### EVOLVE — rehearse migration, don't pretend to finish it

```sh
./kryptweave evolve plan fixtures/demo
./kryptweave evolve demo
```

Migration groups require confirmed protocol and purpose, provider/peer compatibility, versioned format, historical verification/read, recovery/rollback and a reviewed test contract. The bundled native rehearsal uses ephemeral RSA-2048/PSS SHA-256 and ML-DSA-65 keys. It verifies historical and new signatures under explicit version routing, rejects modified messages and invalid versions, and checks that disabled legacy policy rejects old signatures. No silent fallback. A missing native provider reports UNVERIFIED and blocks the demo. This does not define an interoperable protocol, certify PQ readiness or perform a production migration.

### SOVEREIGN — the combined gate

```sh
./kryptweave sovereign review fixtures/demo
./kryptweave sovereign demo
npm run sovereign:demo
```

`review` reports static findings, declaration, reference graph and migration requirements; it always leaves behavior assurance unverified. `gate` consumes compatible passing baseline and candidate receipts, checks policy identity, current static policy and current source/engine/runtime match. A missing, ignored, invalid or changed policy blocks. IMMUNE, SPECTRE, TWIN and EVOLVE are separately executed controls; their reports are not mandatory inputs to this combined gate in v0.30.

See [SOVEREIGN technical guide](docs/SOVEREIGN.md), [Agent Ready](docs/AGENT-READY.md), and [SECURITY.md](SECURITY.md). Existing static `verify` and `protect` remain static/policy operations, not behavior verification aliases.


## Cryptography SDK

A consistent developer API over established provider implementations. No claim of a new fundamental cryptographic primitive.

| Primitive | Intended role |
| --- | --- |
| AES-256-GCM | Authenticated symmetric encryption |
| SHA3-256 | General-purpose digest |
| scrypt | Password hashing and vault password-based derivation |
| ML-KEM-768 | Post-quantum key encapsulation |
| X25519 | Classical key agreement |
| HKDF-SHA384 | Key derivation in the experimental hybrid profile |
| ML-DSA-65 | Post-quantum digital signatures |

### JavaScript / TypeScript

The npm package is not published. For a separate test project, install the reviewed source checkout locally:

```sh
npm install --ignore-scripts /absolute/path/to/kryptweave
```

Authenticated encryption with context binding:

```js
import { generateKey, seal, open } from 'kryptweave';

const key = generateKey(); // disposable synthetic demonstration
const context = 'tenant/42/customer/7/email';

const ciphertext = seal('demo@example.invalid', { key, context });
const plaintext = open(ciphertext, { key, context });

console.log(plaintext.toString('utf8'));
```

The wrong key, wrong context or modified authenticated fields cause decryption to fail. Context is public and must be derived from trusted application state; it does not provide access control. A randomly generated demo key is not a persistent key management strategy.

Password verification and hashing:

```js
import { hash, hashPassword, verifyPassword } from 'kryptweave';

console.log(hash('synthetic message')); // SHA3-256 digest

const record = await hashPassword('synthetic-demo-password');
console.log(await verifyPassword('synthetic-demo-password', record));
```

A general-purpose hash is not a substitute for a password KDF. The password SDK does not implement login rate limits, sessions or MFA.

### Python

Install from the reviewed source checkout in an isolated environment:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install ./sdk/python
```

```python
from kryptweave import generate_key, seal, open

key = generate_key()
context = "tenant/42/customer/7/email"

ciphertext = seal("demo@example.invalid", key=key, context=context)
print(open(ciphertext, key=key, context=context).decode("utf-8"))
```

Python and Node.js can read each other's compatible symmetric envelopes and password records. They must use the correct shared key/context or password record, respectively.

### Universal compatibility

| Capability | Node / TS | Python | Go symmetric | Web Crypto |
| --- | :---: | :---: | :---: | :---: |
| AES-256-GCM (`kws1`) | Yes | Yes | Yes | Yes |
| Context binding | Yes | Yes | Yes | Yes |
| scrypt (`kwp1`) | Yes | Yes | — | — |
| SHA3-256 | Yes | Yes | — | — |
| Hybrid PQ (`kwq1`) | Native PQ | — | — | — |
| ML-DSA-65 (`kwd1`) | Native PQ | — | — | — |
| Local Vault | Yes | — | — | — |

The Go symmetric module lives in `sdk/go`; its module path is currently a placeholder, not a published `go get` endpoint. The separate Go research module uses the incompatible `kw1` format. Web Crypto is an optional SDK adapter, not a browser requirement for KryptWeave's tooling.

[Wire formats](docs/FORMAT.md) · [Interoperability](docs/INTEROP.md)

### Wire format registry

The version prefixes are part of the format, not decorative labels. Readers must use the correct decoder and reject unknown versions. All fields below use the documented canonical unpadded base64url encoding where applicable. None of the custom containers is asserted to be an independently reviewed standard.

| ID | Encoding / role | Provider coverage |
| --- | --- | --- |
| `kws1` | `nonce.ciphertext.tag` — symmetric AEAD | Node, Python, Go symmetric, Web Crypto |
| `kwp1` | `salt.derived` — password verification record | Node, Python |
| `kwq1` | `kem.ep.iv.ct.tag` — experimental hybrid public-key encryption | Native Node PQ |
| `kwd1` | Framed message signature encoded after prefix | Native Node PQ |
| `kwv1` | Encrypted snapshot of symmetric key-ring state | Node |
| `kwvr1` | Vault ID, key ID and nested `kws1` envelope | Node |
| `kw1` | Original independent Go recipient-encryption research format | Separate Go module |

**Symmetric profile (`kws1`):** 32-byte key, random 12-byte nonce, 16-byte GCM tag, up to 16 MiB plaintext. AAD is `UTF8("kryptweave/kws1/aes-256-gcm") || 0x00 || UTF8(context)`. The context is external, public, nonempty, and at most 1024 UTF-8 bytes. No embedded key identifier or sender identity is provided.

**Password profile (`kwp1`):** scrypt with `N = 131072`, `r = 8`, `p = 1`, random 16-byte salt and 32-byte output. The approximate core memory cost `128 × N × r` is 128 MiB. Cost parameters are fixed by the format, not accepted from an untrusted record. The Node module's concurrency slot is shared with vault derivation; a real service would need its own rate limits and resource isolation. No password normalization is applied.

For random 96-bit nonces, the birthday approximation is `Pr[collision] ≈ q(q−1)/2^97` for `q` independent draws at sufficiently small collision probability. That is not a complete GCM security bound. The SDK does not count key usage; the security notes suggest a conservative external limit such as `2^24` encryptions per key, lower where appropriate. Count across all processes and SDKs using that key.

### Web Crypto adapter

An optional browser-compatible library, not a browser UI for KryptWeave:

```js
import { generateKey, seal, open } from 'kryptweave/web';
const key = await generateKey();
const context = 'synthetic/web/message';
const record = await seal('demo', { key, context });
console.log(new TextDecoder().decode(await open(record, { key, context })));
```

Generated keys are nonextractable Web Crypto keys. This does not prevent hostile same-origin code or XSS from invoking cryptographic operations. Never expose server-owned keys to a browser merely to use this adapter.

## Post-quantum cryptography

A quantum computer capable of breaking today's public-key systems would not care how modern your frontend looks.

But that does not mean we should replace every cryptographic primitive with whatever has the longest name. RSA, elliptic-curve algorithms, symmetric encryption and hash functions have different roles and different quantum threat models.

KryptWeave explores migration using ML-KEM-768, X25519 and ML-DSA-65 through Node.js native providers. The custom hybrid envelope is experimental; it is not a claim of X-Wing, HPKE or FIPS validation.

```sh
./kryptweave pq-status
npm run pq:demo
npm run pq:bench
```

### Hybrid encryption (experimental)

```js
import { generatePQKeys, pqSeal, pqOpen } from 'kryptweave';

const { publicKey, privateKey } = generatePQKeys();
const context = 'lab/message/1';

const envelope = pqSeal('synthetic message', { publicKey, context });
console.log(pqOpen(envelope, { privateKey, context }).toString('utf8'));
```

### Digital signatures (experimental)

```js
import {
  generatePQSigningKeys, pqSign, pqVerify
} from 'kryptweave';

const { publicKey, privateKey } = generatePQSigningKeys();
const message = 'synthetic transaction';
const context = 'lab/signatures';

const signature = pqSign(message, { privateKey, context });
console.log(pqVerify(message, signature, { publicKey, context }));
```

The hybrid encryption API requires both recipient private-key components and does not silently fall back to legacy formats. Signatures use ML-DSA-65, not a hybrid signature scheme. Public-key encryption alone does not authenticate senders or prevent replay. See the [PQ construction and threat model](docs/PQ.md).

### Hybrid construction

```mermaid
flowchart TD
    A[Recipient ML-KEM-768 public key] --> M[Native ML-KEM encapsulation]
    B[Recipient X25519 public key] --> X[Fresh ephemeral X25519 agreement]
    M --> C[32-byte ML-KEM shared secret]
    X --> D[32-byte X25519 shared secret]
    C --> E[X-Wing draft rev 11 combiner]
    D --> E
    X --> E
    B --> E
    E --> H[HKDF-SHA384 with transcript hash]
    T[Framed recipient keys, KEM ciphertext, ephemeral key and context] --> H
    H --> G[AES-256-GCM]
    T -->|AAD| G
    P[Plaintext and fresh 12-byte nonce] --> G
    G --> W[kwq1 envelope]
```

The actual combiner is `SHA3-256(ss_M || ss_X || ep_X || pk_X || 0x5c2e2f2f5e5c)`. The key is derived using HKDF-SHA384 with the combined secret as IKM, empty salt, `SHA384(transcript)` as info and 32 output bytes. Transcript parts are length-prefixed with unsigned 32-bit big-endian lengths. The full transcript is used as GCM AAD. See [PQ.md](docs/PQ.md) for the exact domain strings and key serialization.

| Hybrid envelope field | Bytes (before encoding) |
| --- | ---: |
| ML-KEM-768 ciphertext | 1088 |
| Ephemeral raw X25519 public key | 32 |
| GCM nonce | 12 |
| Ciphertext | 0–16,777,216 |
| GCM authentication tag | 16 |

The signature format uses native pure ML-DSA-65 over a length-prefixed domain, context and message; raw signatures are 3309 bytes. The hybrid encryption container is **not** a conformant X-Wing or HPKE implementation. A combiner from a draft does not establish a security proof for the surrounding construction. Public-key authenticity, replay protection, separate key management, cross-provider conformance and security review remain external or unfinished. This is not FIPS validation.

## Key Vault and rotation

The local vault demonstrates explicit key lifecycle management. New writes use the active key; old keys remain available for decryption through the vault API.

```js
import { createVault } from 'kryptweave';

const vault = createVault({ tenant: 'synthetic-tenant' });
const context = 'record/42';

const before = vault.encrypt('synthetic data', { context });

vault.rotate();
const after = vault.reencrypt(before, { context });

console.log(vault.decrypt(after, { context }).toString('utf8'));
vault.lock();
```

Run the disposable snapshot/recovery experiment:

```sh
npm run vault:demo
```

This is an in-memory demonstration, not a production key management system. There is no automatic durable persistence, usage accounting, external authorization or rollback protection. Save and verify encrypted snapshots before relying on a new key. Tenant binding is not tenant access control.

[Vault specification](docs/VAULT.md)

### Persistent vault storage

Evolution adds file-backed snapshots without changing the original `kwv1` or `kwvr1` formats. New destinations are exclusive; rotation does not overwrite the source snapshot.

```mermaid
flowchart LR
    A[Authenticated v1 snapshot] --> B[Unlock with expected tenant]
    B --> C[Check expected active version]
    C --> D[Rotate in memory]
    D --> E[Encrypt and verify new snapshot]
    E --> F[Exclusive v2 publication]
    F --> G[Explicitly select v2 for new writes]
    F --> H[Authenticated backup copy]
    A --> I[Preserved v1 file]
```

| API | Contract |
| --- | --- |
| `createVaultFile(file, {tenant, password})` | Create a new encrypted snapshot and return metadata |
| `openVaultFile(file, {tenant, password})` | Authenticate and return a `LocalVault`; lock after use |
| `rotateVaultFile(source, destination, {tenant, password, expectedVersion})` | Verify source and expected version, write new snapshot |
| `backupVaultFile(source, destination, {tenant, password})` | Authenticate and copy exact encrypted bytes to new file |

Use a private directory outside the repository. The following passphrase is intentionally public and only suitable for this disposable demonstration:

```sh
VAULT_DIR="$(mktemp -d)"
chmod 700 "$VAULT_DIR"
VAULT_DIR="$(cd "$VAULT_DIR" && pwd -P)"
printf '%s\n' 'synthetic-only-demo-passphrase' | \
  ./kryptweave vault-store init "$VAULT_DIR/v1.kwv" --tenant=demo --password-stdin
printf '%s\n' 'synthetic-only-demo-passphrase' | \
  ./kryptweave vault-store rotate "$VAULT_DIR/v1.kwv" "$VAULT_DIR/v2.kwv" \
    --tenant=demo --expect-version=1 --password-stdin
printf '%s\n' 'synthetic-only-demo-passphrase' | \
  ./kryptweave vault-store status "$VAULT_DIR/v2.kwv" --tenant=demo --password-stdin
printf '%s\n' 'synthetic-only-demo-passphrase' | \
  ./kryptweave vault-store backup "$VAULT_DIR/v2.kwv" "$VAULT_DIR/backup-v2.kwv" \
    --tenant=demo --password-stdin
```

Never place a real passphrase in command history, arguments, source, logs or documentation. CLI metadata contains key identifiers and versions, not raw key bytes. POSIX storage requires trusted canonical private directories, owner-only single-link regular files, hard-link support and file/directory fsync. Concurrent writers and network filesystems are outside the supported threat model. A valid but older snapshot can still be restored; there is no trusted rollback counter, external KMS, HSM, automatic current-file pointer or multi-process transaction manager. Rotation is not revocation. See [VAULT-STORE.md](docs/VAULT-STORE.md).

## AutoFix, rollback and automation

Automation should remove repetitive work, not remove accountability.

```sh
./kryptweave fix /path/to/your/project --dry-run
```

For an eligible Node HTTPS Agent configuration, AutoFix can prepare a certificate-validation change from `rejectUnauthorized: false` to `true`. The file-specific preview must be reviewed and its ID supplied before applying. Menu option 4 guides this process.

Rollback requires the corresponding preview ID and intentionally restores the previous, potentially unsafe setting. Use version control and run application tests.

No blind password migration, key replacement or nonce rewrite is performed.

| Command | Purpose |
| --- | --- |
| `audit` | Inspect source and produce findings |
| `verify` | Run a scan with a failure threshold |
| `review` | Audit, migration plan and optional JSON export |
| `init` / `policy` | Create or inspect project policy |
| `protect` / `watch` | One-time or recurring policy checks |
| `fix` / `rollback` | Narrow, explicitly approved source changes |
| `integrate` | Preview or create staged integration helpers |
| `ai` / `mcp-config` | Print assistant configuration |
| `ci` | Print CI integration guidance |
| `compare` / `lab bench` | Run synthetic local benchmarks |
| `doctor` | Inspect runtime capabilities |
| `release-verify` | Verify a release artifact against a manifest |

`./kryptweave --help` lists exact arguments. Commands that act as policy gates return `0` for pass, `2` for a failed gate and `1` for operation/configuration errors. Ordinary `audit` is informational by default; use `verify` or `protect` for enforcement.

For CI packaging and reviewed local tarball installation, see [project policy and CI](docs/PROJECT.md).

## Evolution: from crypto calls to reviewable decisions

A cryptographic inventory is not a security strategy. Neither is adding `security.ts` and asking an AI assistant to call it a day. Evolution extends the developer workflow without silently rewriting data or inventing new cryptographic primitives.

| Module | First inspection | Details |
| --- | --- | --- |
| Sentinel | `./kryptweave sentinel .` | [Policy review and SARIF](docs/SENTINEL.md) |
| Autopilot | `./kryptweave autopilot .` | [Staged onboarding](docs/AUTOPILOT.md) |
| Quantum Migration | `./kryptweave quantum .` | [Candidate CBOM and planning](docs/QUANTUM.md) |
| Persistent Vault | Menu option 30 | [Snapshot files](docs/VAULT-STORE.md) |
| Crypto Firewall | Menu option 31 | [Opt-in SDK policy](docs/FIREWALL.md) |
| Source Intelligence | `./kryptweave audit . --json` | [Bounded AST hints](docs/INTELLIGENCE.md) |

Run commands from the KryptWeave checkout against an explicitly selected trusted project path. Sentinel needs a reviewed policy. CBOM is candidate source evidence, not a complete deployed inventory; the firewall does not intercept arbitrary calls. Persistent Vault is not an HSM or enterprise KMS. Autopilot does not rewrite existing application code or databases. The MCP remains read-only.

Evolution recognizes some earlier constant aliases and password hash handles rather than pretending all cryptography fits on one line. It is still a heuristic source analyzer, not a whole-program semantic or runtime security proof. No new cryptographic wire formats are introduced by these changes.

### Sentinel / policy and evidence

```sh
./kryptweave sentinel "$PROJECT"
./kryptweave sentinel "$PROJECT" --format=sarif --output=security-report.sarif
./kryptweave inventory "$PROJECT" --output=security-report-inventory.json
```

For a Git repository root, optionally add `--base=FULL_COMMIT_ID` to identify paths changed between a locally available commit and HEAD. Sentinel still scans the current working tree; existing high findings are not suppressed. Uncommitted changes are not part of that Git comparison. A path hint is not evidence that a specific finding was introduced by a commit.

The SARIF 2.1.0 exporter records fixed rule IDs, severity, escaped relative locations and coverage metadata; it does not include matching secret values or snippets. It has not been independently schema-certified or validated against every consumer. A report may contain sensitive filenames. New report files are created exclusively, so choose unused output names.

| Gate result | Exit |
| --- | ---: |
| Policy passes | `0` |
| Findings exceed policy, scan empty or known incomplete | `2` |
| Operation or configuration error | `1` |

CI must require this check before a merge if enforcement is desired. KryptWeave does not install branch protection or automatically block Git commits. Do not run an untrusted pull request's modified copy of a scanner with privileged credentials.

### Autopilot / staged integration

```mermaid
flowchart TD
    A[Discover project metadata] --> B[Read-only audit and plan]
    B --> C{Reviewed policy exists?}
    C -->|No| D[Explicit policy stage approval]
    D --> E[Create missing policy exclusively]
    E --> F[Generate fresh preview]
    C -->|Yes| F
    F --> G{Valid policy, supported stack, bounded complete scan?}
    G -->|No| H[Stop and review]
    G -->|Yes| I[Explicit integration stage approval]
    I --> J[Create new helper bundle]
    J --> K[Developer reviews and wires application]
```

```sh
./kryptweave autopilot "$PROJECT" --stack=auto --profile=standard --json
# Replace POLICY_ID with the exact reviewed policy preview ID.
./kryptweave autopilot "$PROJECT" --stack=auto --profile=standard \
  --stage=policy --expect=POLICY_ID
# Obtain a new preview before the next stage.
./kryptweave autopilot "$PROJECT" --stack=auto --profile=standard --json
# Replace INTEGRATION_ID with the new reviewed integration preview ID.
./kryptweave autopilot "$PROJECT" --stack=auto --profile=standard \
  --stage=integration --expect=INTEGRATION_ID
```

These placeholders are not executable approval IDs. Staging requires exact current 64-character hexadecimal preview IDs and consistent options. Existing policy files and helper directories are not replaced. The engine identifies candidate fields in conventional Prisma schemas, stages server-side Node/Python helper files and emits guidance. It does not rewrite business logic, run a database migration, provision keys, install dependencies or activate CI. High findings can remain during staging; a generated plan is not a successful policy gate. IDs bind displayed plan and metadata, not every source byte.

### Quantum / migration and candidate CBOM

```sh
./kryptweave quantum "$PROJECT" --json --output=quantum-plan.json
./kryptweave cbom "$PROJECT" --output=crypto-candidates.cdx.json
```

The planner orders review of algorithm references, not business risk or deployment readiness.

| Review order | Algorithm family | Engineering question |
| :---: | --- | --- |
| 1 | RSA, classical EC | Is it key establishment or signing? Which protocol and retention period apply? |
| 2 | Legacy digests/ciphers | Is the use security-sensitive? How will existing records remain recoverable? |
| 3 | PQ / password KDF | Which exact provider, variant and parameters are in use? |
| 4 | SHA-256, SHA-3, AES-GCM | Is the algorithm appropriate for its context? Are nonce and key controls adequate? |

The candidate export uses CycloneDX 1.6 JSON cryptographic algorithm components and source evidence. Recognized labels are allowlisted, distinct same-line labels survive, and ambiguous family hints remain outside concrete algorithm components. No deployed assets, certificates, key material, security categories or key sizes are invented. No dependency or runtime inventory completeness claim. Validate against the [official CycloneDX schema](https://github.com/CycloneDX/specification/blob/master/schema/bom-1.6.schema.json) before compliance ingestion. An empty component list is not evidence of zero cryptography.

### Firewall / runtime policy

```js
import { createCryptoFirewall, generateKey } from 'kryptweave';

const crypto = createCryptoFirewall({
  schema: 'kw-firewall-v1',
  allow: ['seal', 'open'],
  contextRoot: 'tenant/demo'
}, { symmetric: generateKey() }); // disposable synthetic key

const context = 'tenant/demo/customer/7';
const record = crypto.seal('synthetic record', context);
console.log(crypto.open(record, context).toString('utf8'));

// Denied: outside the configured namespace.
try {
  crypto.open(record, 'tenant/other/customer/7');
} catch {
  console.log('Context denied');
}
```

| Operation | Profile | Exact binding role |
| --- | --- | --- |
| `seal`, `open` | AES-256-GCM / `kws1` | `symmetric` |
| `pqSeal` | Hybrid `kwq1` | `kemPublic` |
| `pqOpen` | Hybrid `kwq1` | `kemPrivate` |
| `pqSign` | ML-DSA-65 / `kwd1` | `signPrivate` |
| `pqVerify` | ML-DSA-65 / `kwd1` | `signPublic` |
| `hash` | SHA3-256 | None |
| `hashPassword`, `verifyPassword` | scrypt / `kwp1` | None |

The adapter copies and freezes the policy and binds role-specific key objects at construction. It denies operations absent from the allowlist. A namespace must equal the configured root or be a descendant separated by `/`; segments contain nonempty ASCII letters, digits, underscores or hyphens. Root length is at most 256 characters, context length at most 1024. Hash and password operations are context-free. The policy validator rejects missing or extra key roles. It does not prove key provenance, prevent key reuse between wrappers or establish public/private key correspondence.

```sh
./kryptweave firewall-policy --allow=seal,open --context-root=tenant/demo
```

This prints a validated policy and does not access keys or write files. The application must explicitly use the adapter. Code can bypass it by calling other providers directly. Namespace binding is not authorization. No OS hook, network interception, automatic instrumentation or protection from malicious code in the same process is claimed.

### Source Intelligence / bounded static analysis

```js
import { createHash } from 'node:crypto';
const algorithm = 'sha256';
const digest = createHash(algorithm);
const input = request.body.password;
digest.update(input);
```

Evolution can follow selected earlier unique top-level `const` bindings and simple chains, including selected TypeScript wrappers. In this synthetic example it can associate a password-like input with a fast hash handle (`KW002`) and retain SHA-256 inventory (`KW008`). The same digest used for file integrity is not automatically a high-severity finding.

| Boundary | Implementation |
| --- | --- |
| AST provider | TypeScript 5.8.3 syntax parser |
| Work limit | 250,000 visited nodes per bounded AST pass |
| Constant resolution | At most 12 alias-resolution steps |
| Source execution | None |
| Inter-file semantic resolution | Not provided |
| Taint and complete control-flow analysis | Not provided |
| AutoFix surface | Unchanged, narrow TLS patterns only |

The rules operate on evidence and naming hints, not runtime facts. Mutable objects referenced by `const`, nested scopes, cross-file aliases, dynamic values and shadowed bindings can defeat simplistic reasoning; these are documented limits. A clean scan cannot prove absence of vulnerabilities. See [INTELLIGENCE.md](docs/INTELLIGENCE.md).

---

## Measured, not marketed

### Sovereign v0.30 maintainer verification

Observed on the maintainer's Apple M3, Node v24.24.0, OpenSSL 4.1.1. These are local synthetic results, not third-party audit results or a claim about the subsequently merged commit's CI.

| Verification | Observed result |
| --- | ---: |
| Node regression | 176 passed / 0 failed / 0 skipped |
| Full release regression | 15/15 groups passed |
| Bundled acceptance (also rerun standalone) | Gate true |
| Baseline verification / TWIN source and copy stability | Pass / true / true |
| Deliberately broken candidate / comparison / combined gate | Blocked / blocked / blocked |
| Specific regression | `wrong_context_rejection` |
| IMMUNE variant detection | 6/6 (250 worker calls across variants, baseline separate) |
| SPECTRE normal / repeat case | Pass / blocked; one reuse observed and blocked |
| EVOLVE native signature transition | 8/8 VERIFIED; RSA-PSS 256 bytes, ML-DSA-65 3309 bytes |
| Native hybrid PQ demo | Round trip, wrong context and missing component rejection passed |
| Cross-runtime `kws1` round trips / `kwp1` verification | 48 / 2 |
| Bounded Go fuzzing | 241,755 executions; run passed |
| npm dry-run package inventory | 72 files; private guard enabled |

```sh
npm run test:sovereign
npm run sovereign:demo
KW_PYTHON="$PWD/.venv-kw/bin/python" npm run release:check
```

The [recorded M3 acceptance JSON](.github/evidence/sovereign-v0.30-m3-acceptance.json) is the report extracted from the maintainer terminal transcript, with JSON whitespace normalized. It is unsigned and has no independent provenance.

The deliberately failing candidate is part of the acceptance test. The outer acceptance gate is true **because** the invalid candidate is rejected. The recorded output includes `productionVerified: false`. These are observations on the maintainer's local source; the published tag, CI result and release archive must be checked separately. Six bundled defects are not a measured recall rate against independent security benchmarks. No external comparison or side-channel assessment is claimed.

### Evolution release and acceptance evidence

| Evidence | Observed result | Scope |
| --- | --- | --- |
| v0.20 Node regression, Linux x64 / Node 22.16.0 | 132 passed / 0 failed / 9 skipped (141 total) | Native-PQ-dependent cases skipped |
| v0.20 synthetic product acceptance, Linux x64 / Node 22.16.0 | 12 groups passed / 0 failed / 1 skipped | Reconstructed source; native PQ skipped |
| v0.19 full local regression, Apple M3 / Node 24.24.0 | 134/134 Node; 14/14 groups; native PQ ready | Historical local full-profile run |
| v0.19 cross-runtime tests | 48 round trips / 2 password cross-verifications | Synthetic fixtures only |
| v0.19 bounded Go fuzz run | 212,786 executions; run passed | Bounded fuzzing, not exhaustive proof |
| v0.20 published archive | 203,318 bytes; SHA-256 matched GitHub asset digest | Integrity only; unsigned |

The v0.20 maintainer-side final full regression transcript is not reproduced here. Do not interpret a test count as a successful native-PQ run. Consult the actual [Evolution main CI run](https://github.com/0x01776Prt/kryptweave/actions/runs/50512796099) for its recorded conclusion rather than assuming it. The release was published as a prerelease.

### Synthetic acceptance scenario

The development acceptance harness created a disposable Next.js/Prisma-shaped fixture containing four intentionally planted high-severity findings. It did not execute the vulnerable fixture as a web application. This is observed behavior in that particular fixture, not a claim about all applications.

```text
KRYPTWEAVE / EVOLUTION — PRODUCT ACCEPTANCE
Node v22.16.0 | linux/x64 | synthetic data only

[PASS] CLI version
[PASS] Four planted high findings detected
[PASS] Read-only Autopilot preview
[PASS] Staged policy and helper creation; stale ID rejected
[PASS] Sentinel blocks unsafe fixture; SARIF exported
[PASS] Candidate CBOM and quantum review
[PASS] Approved TLS AutoFix and exact rollback
[PASS] Sentinel passes after manual fixture remediation
[PASS] Generated adapter rejects missing key and wrong context
[PASS] Runtime Firewall denies disallowed requests
[PASS] Persistent Vault rotation and recovery
[PASS] MCP six tools and path-override rejection
[SKIP] Native PQ unavailable on this runtime

RESULT: 12 PASS | 0 FAIL | 1 SKIP
```

Output above is a condensed transcription of the recorded acceptance log, not a live terminal session or an independent penetration test. The harness was run on reconstructed v0.20 source, not the downloaded GitHub asset. Other planted findings were remediated manually by the harness; AutoFix did not repair them all.

### Genesis verification (historical)

The following results were recorded during development and the Genesis release verification. They are regression evidence, not a proof of security.

| Genesis v0.14.0 verification | Recorded result |
| --- | ---: |
| Node.js tests on Apple M3, native PQ enabled | 96 passed, 0 failed, 0 skipped |
| Full release regression groups | 14 / 14 |
| Cross-language symmetric round trips | 48 / 48 |
| Cross-language password verifications | 2 / 2 |
| Bounded Go fuzz executions on the maintainer's Mac | 205,534; run passed |
| GitHub Actions release CI | 5 / 5 jobs passed |

Release CI covers Node 22/24, macOS and Ubuntu regression jobs, Go tests and vet, bounded fuzzing, package inventory, npm SBOM generation and a scoped npm dependency audit. Node 22 does not provide the native PQ support required by the full profile.

[CI run](https://github.com/0x01776Prt/kryptweave/actions/runs/50493705643) · [Verification records](docs/VERIFICATION.md) · [Hardening notes](docs/HARDENING.md)

### Example benchmark from development

Apple M3, macOS arm64, Node v24.24.0, OpenSSL 4.1.1, 4 KiB synthetic payload, 500 measured repetitions per operation (v0.6 development run).

| Operation | Mean latency | Operations/sec |
| --- | ---: | ---: |
| ML-KEM-768 + X25519 hybrid seal | 0.219 ms | 4,559 |
| Hybrid open | 0.187 ms | 5,340 |
| ML-DSA-65 sign | 0.642 ms | 1,557 |
| ML-DSA-65 verify | 0.143 ms | 7,016 |

These are historical local microbenchmarks, not Sovereign release measurements or comparisons against other libraries. Hardware, runtime, workload and configuration affect results.

```sh
./kryptweave compare
./kryptweave lab bench
npm run pq:bench
```

Compare performance within the intended operation and security context. A faster hash is not necessarily a better password hash; a smaller signature is not necessarily a more suitable signature.

## Architecture

Three distinct execution planes: read-only source review, explicitly authorized synthetic behavior testing, and application cryptography. Installing the review plane does not enforce the application plane. The diagram below shows the original review/application boundaries, followed by the Sovereign assurance plane.

```mermaid
flowchart TB
    subgraph R[Review plane - trusted local project]
      CLI[Terminal CLI]
      MCP[Read-only MCP]
      SC[Bounded source scanner]
      AST[AST and constant hints]
      SENT[Sentinel and policy gate]
      Q[Quantum and candidate CBOM]
      AP[Autopilot preview]
      EX[JSON and SARIF reports]
      CLI --> SC
      MCP --> SC
      SC --> AST
      AST --> SENT
      AST --> Q
      AST --> AP
      SENT --> EX
    end
    subgraph W[Explicit user-approved writes]
      POL[New policy or helper bundle]
      FIX[Narrow TLS AutoFix and rollback]
    end
    AP -->|Fresh approval| POL
    CLI -->|Explicit approval| FIX
    subgraph C[Application execution plane]
      APP[Application code]
      FW[Optional Node runtime policy]
      SDK[Versioned crypto SDKs]
      VAULT[Local encrypted vault files]
      PROV[Native cryptographic providers]
      APP --> FW
      FW --> SDK
      APP --> SDK
      APP --> VAULT
      VAULT --> SDK
      SDK --> PROV
    end
```

The direct application-to-SDK path is intentional in the diagram: the optional firewall cannot govern calls that bypass it. The review plane does not sit in the application's request path or automatically connect to the database. Reports and generated bundles need manual review. MCP has no link to the write plane.

### Sovereign assurance plane

```mermaid
flowchart LR
    A[Reviewed synthetic app] --> B[Explicit adapter]
    C[Contract] --> D[VERITAS]
    B --> D
    E[Git-visible source and policy] --> F[EVIDENCE]
    D --> F
    F --> G[Baseline and candidate]
    G --> H[SOVEREIGN gate]
    I[Static policy check] --> H
    B --> J[IMMUNE campaign]
    E --> K[TWIN copy]
    K --> D
    L[Opt-in SPECTRE] --> M[ATLAS unbound aggregates]
    I --> N[EVOLVE plan]
```

IMMUNE, SPECTRE, TWIN and EVOLVE are separately invoked controls, not mandatory inputs to the current combined gate. No application execution is reachable through MCP. The evidence and adapter processes must be trusted separately.

### Repository map

| Path | Responsibility |
| --- | --- |
| [`bin/kryptweave.mjs`](bin/kryptweave.mjs) | CLI dispatch and argument contracts |
| [`src/index.mjs`](src/index.mjs) / [`src/index.d.ts`](src/index.d.ts) | Node public SDK and TypeScript declarations |
| [`src/pq.mjs`](src/pq.mjs) | Native PQ provider and experimental envelopes |
| [`src/ast.mjs`](src/ast.mjs) / [`src/rules.mjs`](src/rules.mjs) | Bounded syntax analysis and fixed rules |
| [`src/sentinel.mjs`](src/sentinel.mjs) / [`src/project.mjs`](src/project.mjs) | Review, reporting and policy gate |
| [`src/autopilot.mjs`](src/autopilot.mjs) / [`src/integration.mjs`](src/integration.mjs) | Staged integration planning |
| [`src/quantum.mjs`](src/quantum.mjs) | Migration priorities and candidate CBOM |
| [`src/vault.mjs`](src/vault.mjs) / [`src/vault-store.mjs`](src/vault-store.mjs) | Key-ring lifecycle and encrypted persistence |
| [`src/firewall.mjs`](src/firewall.mjs) | Optional runtime adapter |
| [`src/contract.mjs`](src/contract.mjs) / [`src/veritas.mjs`](src/veritas.mjs) | Declared claims and scoped behavior verification |
| [`src/evidence.mjs`](src/evidence.mjs) / [`src/sovereign.mjs`](src/sovereign.mjs) | Source receipts, comparison and combined gate |
| [`src/immune.mjs`](src/immune.mjs) / [`src/twin.mjs`](src/twin.mjs) | Variant campaigns and temporary source copy |
| [`src/spectre.mjs`](src/spectre.mjs) / [`src/atlas.mjs`](src/atlas.mjs) | Explicit runtime observation and source reference graph |
| [`src/evolve.mjs`](src/evolve.mjs) / [`src/agent-ready.mjs`](src/agent-ready.mjs) | Migration rehearsal and agent onboarding |
| [`src/mcp.mjs`](src/mcp.mjs) | Local read-only JSON-RPC tools |
| [`sdk/python/`](sdk/python/) / [`sdk/go/`](sdk/go/) / [`src/web.mjs`](src/web.mjs) | Symmetric adapters |
| [`test/`](test/) / [`tools/`](tools/) / [CI](.github/workflows/ci.yml) | Regression, packaging and release verification |

### Trust boundary matrix

| Boundary | Assumption / control | Not provided |
| --- | --- | --- |
| Crypto provider | Trusted runtime, correct randomness, authentic key distribution | Protection from compromised host or provider |
| Context | Caller supplies trusted, canonical application state | Authentication or authorization |
| Local filesystem | Trusted stable directory, bounded analysis, restrictive file modes | Adversarial concurrent-writer sandbox |
| CI policy | Trusted scanner revision and reviewed policy | Protection from contributors allowed to change the gate |
| Key storage | Explicit snapshot selection and protected passphrase | HSM/KMS, automatic rollback protection, multi-process coordination |
| MCP | Project scope and read-only tool contracts | Control of the external client's data handling |
| Synthetic adapters | Explicit authorization, trusted code, bounded child processes | OS isolation, independent adapter honesty, descendant process containment |
| Evidence | Reviewed contract, policy, adapter and selected engine/runtime identity | Signature, trusted timestamp, dependency attestation, replay protection |
| SPECTRE | Explicit observer and process-local state | Global/cross-process nonce uniqueness or complete operation observation |
| Release | Trusted expected digest; optional independently trusted signature key | Automatic trust establishment or signed-release freshness |

---

## What this project deliberately does not claim

- That SHA-256 is obsolete, RSA is universally broken, or post-quantum algorithms guarantee absolute security.
- That a passed test suite, successful CI run or clean audit report proves an application is secure.
- That a custom envelope is a standardized or independently audited protocol.
- That a context string provides authentication, authorization or tenant access control.
- That a local vault replaces a production KMS or HSM.
- That AI-generated integration code can be trusted without review.
- That package checksums establish the identity of the publisher.

If a security product needs you to stop asking questions in order for its marketing to make sense, keep asking.

Read the full [security model and limitations](SECURITY.md) before experimenting.

## Verification and release integrity

From a trusted installed checkout:

```sh
npm test
npm run test:release
npm run release:package
KW_PYTHON="$PWD/.venv-kw/bin/python" npm run release:check
```

Genesis and Evolution are historical experimental GitHub prereleases. Sovereign v0.30.0 is an experimental source preview; consult [Releases](https://github.com/0x01776Prt/kryptweave/releases) for the published tag and actual asset manifest. npm and PyPI publication are not active, and `private: true` remains enabled in npm metadata. The published release ZIPs are preserved unchanged by this documentation update: they are not silently rebuilt when the `main` README changes.

| Release | Archive | SHA-256 |
| --- | --- | --- |
| [Evolution v0.20.0](https://github.com/0x01776Prt/kryptweave/releases/tag/v0.20.0) | `kryptweave-v0.20.zip` | `be1886c228fd5d0b941060057892139ac6897711efa6049a0f9f175bfcd73e54` |
| [Genesis v0.14.0](https://github.com/0x01776Prt/kryptweave/releases/tag/v0.14.0) | `kryptweave-v0.14.zip` | `08779ee42120207366a050220d72741c8b2be074af6326703fbf16c0c60677e4` |

Download the ZIP and matching JSON manifest from the relevant release. From a separately trusted installed checkout, verify the Evolution artifact before extraction:

```sh
./kryptweave release-verify /path/to/kryptweave-v0.20.zip \
  /path/to/kryptweave-v0.20.manifest.json
```

The published artifact's recorded result was `verified: true, authenticated: false`. A matching checksum confirms integrity against the expected digest, not publisher authenticity. A malicious distributor could replace both an archive and an unsigned manifest. Optional detached Ed25519 manifest verification requires an independently trusted maintainer key; neither release includes such a signature. The verifier does not establish trust or prevent old signed-release rollback. Never use an unverified download's verifier as your sole trust anchor.

[Release checklist and verification](docs/RELEASE.md) · [Changelog](CHANGELOG.md)

## Public development roadmap

Genesis and Evolution remain immutable historical releases. The scoped Sovereign implementation is the v0.30.0 source baseline, not production assurance. Future milestones below are targets, not release dates.

| Milestone | Intended scope / development status |
| --- | --- |
| `v0.21` | Agent Ready — local discovery and MCP probe |
| `v0.22` | Contract — declarative synthetic behavior tests |
| `v0.23` | Veritas — explicit synthetic application and lifecycle verification |
| `v0.24` | Evidence — source-bound local receipts and comparison |
| `v0.25–0.30` | Sovereign — IMMUNE, SPECTRE, ATLAS, TWIN, EVOLVE and combined gate; see [scope](docs/SOVEREIGN.md) |
| `v0.31+` / Identity | Signed evidence, scoped identity and verifier trust design |
| `v0.32+` / Governance | Reviewed contextual policies and protected baseline workflows |
| `v0.33+` / Recovery | External key stores, recovery rehearsals and safer lifecycle controls |
| `v0.34+` / Intel | Reviewed dependency/threat intelligence |
| `v0.35+` / Resilience | Reproducible coverage metrics and independent benchmarks |
| Parallel work | Windows distribution, real framework adapters, agent-client verification, stronger isolation, independent audit |
| `v1.0` | Stable release only after independent review and resolution of critical limitations |

### Genesis → Evolution → Sovereign

| Capability | Genesis | Evolution | Sovereign |
| --- | :---: | :---: | :---: |
| Node test cases | 96 | 141 | 176 |
| Terminal choices | 23 | 31 | 34 |
| Read-only MCP tools | 3 | 6 | 10 |
| Git-aware review / candidate SARIF | — | Yes | Yes |
| Staged Autopilot, candidate CBOM | — | Yes | Yes |
| Persistent vault / runtime SDK policy | — | Yes | Yes |
| Synthetic behavior contracts and lifecycle tests | — | — | Yes |
| Source-bound receipts and regression gate | — | — | Yes |
| Variant campaigns, explicit AES observation, copy rehearsal | — | — | Scoped |
| Native signature transition rehearsal | — | — | Scoped |
| Independent security audit | — | — | — |

## Contributing

I am releasing this because cryptography benefits from scrutiny, not because I think the first public version deserves unquestioning trust.

Reproducible counterexamples, interoperability cases, parser edge cases, false positives, missed detections, threat-model corrections and careful protocol reviews are especially welcome. If a claim in this README cannot survive a test, the claim should change.

See [CONTRIBUTING.md](CONTRIBUTING.md). Report potential security vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/0x01776Prt/kryptweave/security/advisories/new), not through a public issue. Never submit real credentials or sensitive datasets.

### What's still open

Independent cryptographic review, broader cross-provider PQ testing, whole-program semantic/dataflow analysis, external KMS/HSM integration, rollback-resistant key management, Windows installation support and registry publication are outstanding. Rust, Java, .NET and WASM SDKs are not included in Sovereign. These are potential future directions, not shipped capabilities or promises.

## License

[MIT](LICENSE) — Copyright (c) 2026 KryptWeave contributors. Dependencies retain their own licenses.

---

<div align="center">

### KRYPTWEAVE / SOVEREIGN

**Code generation was never the hard part. Trusting what it generated is.**

Read the code. Question the assumptions. Reproduce the result.

[Source](https://github.com/0x01776Prt/kryptweave) · [Releases](https://github.com/0x01776Prt/kryptweave/releases) · [Security](SECURITY.md)

*Algorithms evolve. Your application should not have to start from zero every time they do.*

</div>
