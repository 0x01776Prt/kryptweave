# KryptWeave

**Terminal-first cryptographic infrastructure for AI-assisted development.**

Crypto SDK · Local source audit · Policy gates · Read-only MCP · Integration wizard

> **Experimental public-preview candidate (v0.14.0).** Not independently audited, not production-ready. Do not use real secrets or sensitive production data. KryptWeave wraps established primitives; it does not claim to replace SHA-256 or RSA in all contexts.

## Quick start

On macOS or Linux, extract the trusted source archive into its own directory and run:

```sh
bash install.sh
```

Choose **Core**, **Full**, **Core + Python**, or **Core + Go**. Full requires a native ML-KEM/ML-DSA capable Node runtime (Node 24 recommended), Python 3.10+ and Go. The installer checks the runtime, installs selected dependencies and runs the corresponding regression checks. It opens the numbered terminal workspace automatically. No browser, cloud account or sudo. Registry/toolchain downloads may be required. Homebrew runtime installation requires a separate confirmation.

```sh
bash install.sh --profile=full --yes --no-menu  # unattended, runtimes already installed
./kryptweave menu .
./kryptweave doctor
```

Enter **0** to exit the menu before typing shell commands. A new terminal tab also works. The default demo fixture intentionally contains unsafe examples.

## What you can do

| Capability | Command |
|---|---|
| Scan cryptographic usage | `./kryptweave audit .` |
| Preview a policy | `./kryptweave init .` |
| Create a reviewed policy | `./kryptweave init . --profile=standard --apply` |
| Run the policy gate | `./kryptweave protect .` |
| Continuous foreground review | `./kryptweave watch . --interval=3` |
| Migration and JSON report | `./kryptweave review . --output=report.json` |
| Preview framework integration | `./kryptweave integrate .` |
| AI assistant / MCP setup | `./kryptweave ai .` |
| Compare algorithms | `./kryptweave compare` |
| Verify a release archive | `./kryptweave release-verify ARCHIVE MANIFEST` |

Use these commands from a trusted KryptWeave checkout with a real project path, or install the optional user-local launcher (menu option 20). `protect` and `watch` require an existing policy. Findings are heuristic; neither a clean report nor a passed gate proves security. The scanner does not execute the target project. AutoFix is narrowly scoped to certain Node HTTPS Agent certificate-validation options; it requires exact approval and supports rollback. Database migration and key rotation in a real app are not automatic.

## SDK quick start

The npm package is not yet published. From a separate consumer project, install the reviewed local checkout with `npm install --ignore-scripts /absolute/path/to/kryptweave-v0.14`.

```js
import { generateKey, seal, open } from 'kryptweave';
const key = generateKey(); // synthetic test only; persist a managed key for real deployments
const context = 'tenant/42/customer/7/email';
const ciphertext = seal('demo@example.invalid', { key, context });
console.log(open(ciphertext, { key, context }).toString('utf8'));
```

| Profile | Node | Python | Go symmetric | Web Crypto |
|---|---:|---:|---:|---:|
| AES-256-GCM / `kws1` | yes | yes | yes | yes |
| scrypt / `kwp1` | yes | yes | no | no |
| SHA3-256 | yes | yes | no | no |
| Hybrid PQ / `kwq1` | native PQ | no | no | no |
| ML-DSA-65 / `kwd1` | native PQ | no | no | no |
| Experimental vault | yes | no | no | no |

The separate Go research module uses its own `kw1` format. The Web Crypto SDK is a library, not a browser UI requirement. See [wire formats](docs/FORMAT.md), [interop](docs/INTEROP.md), [PQ](docs/PQ.md), and [vault](docs/VAULT.md). No independent interoperability or protocol conformance claim is made beyond the documented regression cases.

## AI-assisted development

Select **19 — AI integration wizard** to print project-scoped MCP configuration and agent instructions. Select **22 — Application integration wizard** for staged Node/Python helpers, manifest hints and candidate sensitive fields from conventional Prisma schemas. No existing application files, secrets or database rows are changed. The MCP server is read-only; generated helper files need review before use. [Integration guide](docs/INTEGRATION.md) · [Policy guide](docs/PROJECT.md) · [Continuous checks](docs/CONTINUOUS.md).

## Verification and release

```sh
npm test
npm run test:release
npm run release:package
KW_PYTHON="$PWD/.venv-kw/bin/python" npm run release:check
```

Full regression now runs 14 groups, including package inventory. Native PQ is required for the full gate. See [verification records](docs/VERIFICATION.md), [release checklist](docs/RELEASE.md), [security model](SECURITY.md), and [development history](docs/HISTORY.md).

The source ZIP may be distributed with a SHA-256 manifest. Checksum verification alone is not publisher authentication. Optional Ed25519 signing and verification require a separately trusted maintainer key. The current npm publication lock (`private: true`) is intentional. No package or repository is published by the installer.

## License

MIT (see [LICENSE](LICENSE)); confirm maintainer attribution before public release. Dependencies retain their own licenses. Security limitations and disclosure guidance are in [SECURITY.md](SECURITY.md).
