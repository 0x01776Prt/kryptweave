# Application integration (v0.13, experimental)

## Terminal onboarding

Start from a trusted source checkout using `bash install.sh`. Select Full for Node/PQ/Python/Go; the installer runs 13 regression groups. The Core profile can generate either adapter but does not install Python or validate its runtime. In the terminal workspace choose 1 to select a specific project and 22 to open the integration wizard. Choose auto, node, python or both. Review the report. Type `CREATE INTEGRATION` only if the new staging files are wanted. The existing policy wizard (14) remains separate.

The non-interactive CLI emits JSON by default:

```sh
./kryptweave integrate . --stack=node
# Copy the exact id from the preview below; do not run a literal placeholder.
./kryptweave integrate . --stack=node --apply --expect=PREVIEW_ID
```

Exit 0 means preview or creation succeeded (not the security gate); exit 1 means operation failed. Use `protect` for the separate policy gate and its exit status. Auto recognizes root `package.json`, `requirements.txt`, `pyproject.toml`; explicit stack selection is needed when no manifest is detected. Framework detection is a hint, not full project discovery. Prisma hints come only from root `schema.prisma` and `prisma/schema.prisma`, using bounded line-oriented field matching, not a full schema parser. No database connection or data read is performed. Names and paths may be sensitive. A zero candidate count proves nothing about sensitive data.

## Generated output

`.kryptweave-integration/` contains `README.md`, `integration-plan.json`, `AI-INSTRUCTIONS.md`, and selected adapters (`fields.server.mjs` and/or `fields_server.py`). Node selection also includes `kryptweave.yml.template`. The bundle is staging only and does not activate or overwrite source, CI, keys, configuration or packages. An exact preview ID is required; changed observed metadata results in rejection. No protection against a hostile concurrently modified filesystem or crash-atomic transaction is claimed. If generation is interrupted, inspect the new folder manually; never delete a prior bundle automatically.

## Using the adapters (synthetic data only)

Install the reviewed local SDK into the target separately and copy the selected helper into a reviewed server module. Provision `KRYPTWEAVE_DATA_KEY` through trusted secret management; the key must be 32 random bytes encoded in canonical unpadded base64url. Never embed, log, or expose it. Verify recovery before encrypting persistent data. Do not use the same key across tenants if your threat model requires key isolation. For Next.js, enforce server-only imports and the Node runtime. For Express, FastAPI and Flask, use the helper inside authenticated application service code; never expose generic encryption/decryption routes.

Node example (after copying into the service folder):

```js
import { encryptField, decryptField } from './fields.server.mjs';
const ciphertext = encryptField('synthetic@example.invalid', 'tenantA', 'record1', 'email');
const recovered = decryptField(ciphertext, 'tenantA', 'record1', 'email');
```

Python example (after copying into the service folder):

```python
from fields_server import encrypt_field, decrypt_field
ciphertext = encrypt_field('synthetic@example.invalid', 'tenantA', 'record1', 'email')
recovered = decrypt_field(ciphertext, 'tenantA', 'record1', 'email')
```

Decryption returns bytes; both adapters agree on ASCII identifier framing. The key must be managed separately and the same context reconstructed from trusted application state. The helper does not rotate keys, maintain a key ID, control access, or provide a data migration. Do not use the experimental helpers for production secrets. For password storage, use the separate password SDK and an application authentication design. Do not encrypt passwords for later recovery.

## CI and migration

Review the generated guide, initialize a policy separately, install the reviewed local tarball with a lockfile, and review/pin CI action versions before activating the template. No workflow is installed automatically. Migration is a manual planning checklist; backup verification, durable key management, dual reads, index changes, batch backfill and recovery must be designed per application. Never drop old keys or plaintext before a reviewed and verified recovery path. The staged helper contains no post-quantum mode. Native PQ in the CLI does not establish target application readiness.

Run `npm run test:integration` for seven Node tests and `npm run integration:demo` after a Python-capable setup for a disposable two-way generated-adapter round trip. Full installation includes these via the release gate. Independent security review remains outstanding.
