# KryptWeave

**Build fast. Encrypt correctly. Evolve securely.**

Terminal-first cryptographic infrastructure for AI-assisted development.

[![CI](https://github.com/0x01776Prt/kryptweave/actions/workflows/ci.yml/badge.svg)](https://github.com/0x01776Prt/kryptweave/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v0.14.0%20%2F%20Genesis-238636)](https://github.com/0x01776Prt/kryptweave/releases/tag/v0.14.0)
[![License](https://img.shields.io/badge/license-MIT-30363d)](LICENSE)
[![Status](https://img.shields.io/badge/status-experimental-d29922)](SECURITY.md)

[Get Genesis](https://github.com/0x01776Prt/kryptweave/releases/tag/v0.14.0) · [Installation](#installation) · [SDK](#cryptography-sdk) · [AI-assisted development](#for-vibe-coders-and-ai-agents) · [Security model](SECURITY.md)

> [!IMPORTANT]
> **Experimental development candidate — v0.20.0 (Evolution).** KryptWeave has not undergone an independent cryptographic security audit. Do not use it with real credentials, financial data or sensitive production information. Use established, audited alternatives for production security requirements.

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

## What KryptWeave is

KryptWeave combines a cryptographic SDK, a local source-code analyzer, a policy engine, a post-quantum laboratory and a guided application-integration toolkit in one terminal-first project.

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
| Terminal Workspace | Interactive installation and 31 operational choices |
| Release Infrastructure | Regression checks, npm SBOM and artifact verification |

No mandatory cloud account. No external AI API. No browser-based management interface. No telemetry service. The installer may download dependencies and toolchains from configured registries.

## Installation

### Interactive setup

On macOS or Linux, clone the current development branch and inspect the source before running it:

```sh
git clone --branch main --depth 1 https://github.com/0x01776Prt/kryptweave.git
cd kryptweave
bash install.sh
```

For the earlier tagged public preview, use the [Genesis release archive](https://github.com/0x01776Prt/kryptweave/releases/tag/v0.14.0). Verify the archive against a trusted checksum before extraction. The published manifest provides integrity checking, not publisher authentication.

The installer detects the platform, checks runtime requirements, installs the selected dependencies and executes the corresponding regression checks. After successful installation, it opens the terminal workspace.

```text
K R Y P T W E A V E  /  0.20.0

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
K R Y P T W E A V E  /  0.20.0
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
./kryptweave ai /path/to/your/project
```

This prints a project-scoped MCP configuration and suggested agent instructions. Configure the compatible MCP client yourself and review its data handling separately.

Suggested instruction for your coding agent:

> Audit the project's cryptographic implementation using KryptWeave. Identify likely problems with file and line references, distinguish algorithm inventory from actual misuse, and propose a migration plan. Do not invent cryptographic protocols, change keys, modify databases or apply patches without explicit approval. Report uncertainties and run relevant tests.

The MCP server is read-only. It exposes local audit, rule listing and migration planning tools; it is not an operating-system sandbox or a remote code execution service.

### 5. Integrate without blind rewrites

```sh
./kryptweave integrate /path/to/your/project
```

The wizard inspects conventional project manifests and Prisma schema paths to identify framework hints and candidate sensitive fields. It can stage Node.js and/or Python helpers in a new `.kryptweave-integration/` directory after explicit approval (menu option 22).

Examples of candidates include emails, phone numbers, identity fields, password hashes and access tokens. These names are hints, not proof of actual sensitive data.

It does **not** connect to databases, read customer records, replace existing application code, generate production keys or activate a CI workflow automatically.

See [application integration](docs/INTEGRATION.md).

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

The previous v0.19 local regression on Apple M3 recorded 134/134 Node tests, 14/14 release groups and 212,786 bounded Go fuzz executions without a detected failure. These are historical development results, not v0.20 release verification or independent certification.

## Measured, not marketed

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

These are historical local microbenchmarks, not v0.14 benchmark measurements or comparisons against other libraries. Hardware, runtime, workload and configuration affect results.

```sh
./kryptweave compare
./kryptweave lab bench
npm run pq:bench
```

Compare performance within the intended operation and security context. A faster hash is not necessarily a better password hash; a smaller signature is not necessarily a more suitable signature.

## Architecture

```text
  TERMINAL / CLI / AI AGENT (MCP)
                 |
    +------------+-------------+
    |                          |
  Security tooling          Crypto SDK
    |                          |
  AST + inventory           AES-GCM / SHA3 / scrypt
  Policy + watch            ML-KEM + X25519 / ML-DSA
  Integration plans         Local key vault
  Approved TLS fixes        Versioned envelopes
    |                          |
    +--------- Regression -----+
                 |
     Release checks / SBOM / artifact verification
```

The policy and scanning tools do not sit in the application's request path. Installing KryptWeave does not automatically encrypt an application, intercept network traffic or enforce authorization.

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

Genesis is distributed as an experimental GitHub prerelease. npm and PyPI publication are not active, and `private: true` remains enabled in the npm package metadata.

The release archive and SHA-256 manifest are available on the [Genesis release page](https://github.com/0x01776Prt/kryptweave/releases/tag/v0.14.0). The published archive SHA-256 is:

```text
08779ee42120207366a050220d72741c8b2be074af6326703fbf16c0c60677e4
```

A matching checksum confirms integrity against the expected digest, not publisher authenticity. Optional Ed25519 manifest verification requires an independently trusted maintainer key; Genesis does not carry a maintainer signature.

[Release checklist and verification](docs/RELEASE.md) · [Changelog](CHANGELOG.md)

## Contributing

I am releasing this because cryptography benefits from scrutiny, not because I think the first public version deserves unquestioning trust.

Reproducible counterexamples, interoperability cases, parser edge cases, false positives, missed detections, threat-model corrections and careful protocol reviews are especially welcome. If a claim in this README cannot survive a test, the claim should change.

See [CONTRIBUTING.md](CONTRIBUTING.md). Report potential security vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/0x01776Prt/kryptweave/security/advisories/new), not through a public issue. Never submit real credentials or sensitive datasets.

### What's still open

Independent cryptographic review, broader cross-provider PQ testing, whole-program semantic/dataflow analysis, external KMS/HSM integration, rollback-resistant key management, Windows installation support and registry publication are outstanding. Rust and WASM SDKs are not included in Genesis. These are potential future directions, not shipped capabilities or promises.

## License

[MIT](LICENSE) — Copyright (c) 2026 KryptWeave contributors. Dependencies retain their own licenses.

---

**KryptWeave / Evolution**

Built for developers who move quickly, agents that generate relentlessly, and people who still believe that understanding what protects your data is worth the effort.

*Algorithms evolve. Your application should not have to start from zero every time they do.*
