# Runtime crypto policy (v0.19 experimental)

This is an explicit Node SDK adapter, not a network firewall, sandbox or runtime hook. Existing APIs are unchanged. Only operations invoked through this wrapper are governed. Use synthetic data pending independent review.

```sh
./kryptweave firewall-policy --allow=seal,open --context-root=tenant/demo
```

The CLI validates and prints a policy, never reads keys or writes files. An empty `--allow=` denies everything. In trusted application initialization, bind keys explicitly:

```js
import { createCryptoFirewall, generateKey } from 'kryptweave';
const crypto = createCryptoFirewall({
  schema: 'kw-firewall-v1',
  allow: ['seal', 'open'],
  contextRoot: 'tenant/demo'
}, { symmetric: generateKey() }); // synthetic key only
const record = crypto.seal('synthetic', 'tenant/demo/customer/7');
console.log(crypto.open(record, 'tenant/demo/customer/7').toString());
// crypto.pqSeal('synthetic', 'tenant/demo/customer/7'); // denied
// crypto.open(record, 'tenant/demo-other/customer/7'); // denied
```

Policy and allowed operations are copied and frozen. Keys are bound at creation, not supplied by request callers. The key binding object must contain exactly the roles used by allowed operations. The wrapper uses fixed primitives, never selects an algorithm from untrusted input and never falls back to another profile. All denials throw (or reject for asynchronous password operations); invalid allowed ciphertext/signatures retain the underlying SDK behavior.

| Operation | Primitive/profile | Required binding |
| --- | --- | --- |
| seal, open | AES-256-GCM / kws1 | symmetric: 256-bit secret KeyObject |
| pqSeal | kwq1 hybrid | kemPublic: ML-KEM-768 and X25519 public keys |
| pqOpen | kwq1 hybrid | kemPrivate: ML-KEM-768 and X25519 private keys |
| pqSign | ML-DSA-65 / kwd1 | signPrivate: ML-DSA-65 private key |
| pqVerify | ML-DSA-65 / kwd1 | signPublic: ML-DSA-65 public key |
| hash | SHA3-256 | none |
| hashPassword, verifyPassword | scrypt / kwp1 | none |

Context-bearing operations accept the exact root or a descendant separated by `/`; each segment must be nonempty ASCII letters, digits, underscores or hyphens. Root maximum 256 characters; context maximum 1024. Existing authenticated context remains unchanged on the wire. This optional stricter syntax may not fit older application contexts. Hash and password methods have no context in the underlying format and the wrapper does not pretend to enforce a namespace on those operations.

Use one wrapper and separately managed keys per real trust boundary. Key type/role validation does not prove provenance or prevent key reuse across wrappers, nor does it prove that configured public and private keys correspond. The caller must control key distribution, retention, nonce budgets, rotation, identity and access checks. The wrapper does not grant authorization for a context; construct it from trusted application state. Do not treat a context string supplied by a remote client as trusted.

No filesystem policy enforcement, key generation, persistent key store, telemetry, automatic instrumentation, global interception or MCP write tools are added. Applications can bypass the adapter by importing other crypto APIs, and malicious code in the same process is outside its threat model. No production claim. See SECURITY.md and existing SDK format documentation.
