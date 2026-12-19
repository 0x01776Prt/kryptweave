# Universal SDK — experimental v0.7

The goal is byte-compatible integration, not a new cryptographic algorithm. The four adapters share the existing `kws1` format (see [FORMAT.md](FORMAT.md)); no previously generated envelope is rewritten. `kwp1` interoperability covers Node and Python only. The `kw1` Go HPKE lab, Node `kwq1`/`kwd1` PQ profiles and `kwv1`/`kwvr1` vault remain separate. No format is silently downgraded.

| Capability | Node / TypeScript | Python | Go | Web Crypto |
|---|---|---|---|---|
| kws1 AES-256-GCM read/write | yes | yes | yes | yes |
| SHA3-256 | yes | yes | — | — |
| kwp1 scrypt password records | yes | yes | — | — |
| PQ and vault | yes (experimental; PQ runtime required) | — | — | — |
| Key export | explicit | explicit | explicit | no (adapter creates nonextractable keys) |

## Local installation

Use reviewed production alternatives for real data. All snippets here use fresh, disposable test keys. Never export server keys to a browser. Never commit any real key. None of the packages are published; names and Go module paths are placeholders pending release.

### Node.js / TypeScript

Install the repository root locally, then use `import { generateKey, seal, open } from 'kryptweave'` as before. The existing API has not changed.

### Python 3.10+ (tested on 3.13)

From repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install ./sdk/python
.venv/bin/python -m unittest discover -s sdk/python/tests -v
```

Dependency downloads may require network access. The Python package uses pyca `cryptography` AESGCM, standard-library `hashlib.scrypt`, `hashlib.sha3_256`, `hmac.compare_digest` and `secrets`. It declares a compatible dependency range; review/lock dependencies for deployment. The KDF is synchronous; use bounded workers and application rate limits.

```python
from kryptweave import generate_key, seal, open
key = generate_key()  # disposable demo; real key persistence is caller-managed
context = 'demo/customer/42'
record = seal('İstanbul', key=key, context=context)
assert open(record, key=key, context=context).decode() == 'İstanbul'
```

### Go 1.23+ (separate symmetric module)

```sh
cd sdk/go
go test ./...
```

The module path is `example.com/kryptweave/symmetric` until publication. To experiment from another Go project, add a local replace (the path is an example):

```sh
go mod edit -require=example.com/kryptweave/symmetric@v0.0.0
go mod edit -replace=example.com/kryptweave/symmetric=/absolute/path/to/kryptweave-v0.7/sdk/go
```

```go
import kw "example.com/kryptweave/symmetric"

// Inside a function; handle each error.
key, err := kw.GenerateKey()
if err != nil { return err }
record, err := kw.Seal([]byte("demo"), key, "demo/customer/42")
if err != nil { return err }
plaintext, err := kw.Open(record, key, "demo/customer/42")
if err != nil { return err }
// Use plaintext locally, never log sensitive data.
_ = plaintext
```

This SDK uses Go standard-library AES, GCM and crypto/rand; it is independent of the older root Go PQ prototype and does not require its toolchain. No third-party dependency. Go `Seal` accepts bytes, not an implicit string encoding.

### Web Crypto adapter (not WebAssembly)

```js
import { generateKey, seal, open } from 'kryptweave/web';
const key = await generateKey(); // nonextractable, ephemeral client-side key
const context = 'local-demo/42';
const record = await seal('demo', { key, context });
const plaintext = new TextDecoder().decode(await open(record, { key, context }));
```

Requires a modern secure-context Web Crypto runtime and ESM (including `String.prototype.isWellFormed`, TextEncoder, atob/btoa). Tested using Node Web Crypto, not real browsers or bundlers. For client-owned data only; nonextractable keys do not protect against malicious scripts in the same origin. No persistence, export, hash, password, PQ or vault in this adapter. `importKey` exists for explicitly managed client-owned keys and synthetic interoperability tests; never send server-owned keys to client code. Use a separate reviewed design for end-to-end key distribution.

## Contract and cross-runtime verification

- AES-256-GCM with 32-byte key, fresh random 12-byte nonce, 16-byte tag. Maximum plaintext 16 MiB. Context is a nonempty, well-formed Unicode string of at most 1024 UTF-8 bytes; trusted caller supplies it. Wire fields use canonical unpadded base64url; empty ciphertext is valid. All adapters reject unknown profiles, wrong key/context and modified fields. Keys transfer only via explicit secret management; test vectors are public synthetic data.
- Use bytes for arbitrary binary. For text interoperability, use well-formed UTF-8 without normalization. Python/Web reject malformed Unicode input; the original Node SDK retains its historical string-to-byte conversion. Go input is bytes. Password records preserve the exact existing fixed KDF profile; malformed records return false, operational failures propagate.
- The shared fixed vectors are generated with native Python AESGCM from deliberately public test-only key and nonces. Never use those values for real data. These are project regression vectors, not external NIST vectors or a conformance certificate. The harness also generates fresh randomized envelopes and reads them in all four adapters. Each of 16 writer/reader pairs uses empty, binary, and Unicode payloads (48 round trips). It independently cross-verifies randomized password records in both directions.

```sh
# From root after npm ci, Python local package installation and Go installation:
npm test
.venv/bin/python tools/interop.py
```

No live services, data, or secrets needed. Test-only stdin bridges are not production command-line interfaces or network services. The harness uses a temporary Go binary and deletes it afterward.

## Limits

All earlier security warnings still apply. No independent audit, compliance claim, standardized wire format, automatic migration, replay protection, usage accounting or guaranteed memory erasure. Enforce a per-key random-nonce usage budget across runtimes and processes, with managed rotation; use a conservative limit such as 2^24 encryptions or lower. Sharing a key across runtimes does not create separate budgets. Do not use one key across unrelated trust domains. Context binding is not authorization. Rust and WASM SDKs are deferred, and no cross-language PQ or vault claim is made.

Provider references: https://cryptography.io/en/stable/hazmat/primitives/aead/ ; https://pkg.go.dev/crypto/cipher ; https://developer.mozilla.org/en-US/docs/Web/API/AesGcmParams ; https://docs.python.org/3/library/hashlib.html .
