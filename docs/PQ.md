# Post-quantum research profiles (v0.5)

**Experimental, not audited, not a production protocol.** Requires a Node.js build with native ML-KEM and ML-DSA support (24.7+; tested 24.11.1). `pq-status` probes both algorithms with ephemeral keys. On unsupported runtimes, PQ operations throw rather than silently using classical cryptography. The older SDK remains available with Node 22. No extra dependency for PQ. This is not FIPS certification.

```js
import { generatePQKeys, pqSeal, pqOpen, generatePQSigningKeys, pqSign, pqVerify } from 'kryptweave';
const encryption = generatePQKeys(); // ephemeral demo keys; manage separately for real deployments
const signing = generatePQSigningKeys();
const context = 'tenant/42/invoice/7';
const message = 'Synthetic invoice';
const envelope = pqSeal(message, {publicKey: encryption.publicKey, context});
const recovered = pqOpen(envelope, {privateKey: encryption.privateKey, context});
const signature = pqSign(message, {privateKey: signing.privateKey, context});
const valid = pqVerify(recovered, signature, {publicKey: signing.publicKey, context});
```

## kwq1 encryption format

The native provider generates independent ML-KEM-768 and X25519 key pairs. The sender uses native ML-KEM encapsulation and a fresh ephemeral X25519 key pair. The recipient decapsulates and performs X25519. Both secrets must be 32 bytes; all-zero X25519 outputs are rejected. The combiner is the X-Wing revision 11 combiner:

`combined = SHA3-256(ss_M || ss_X || ep_X || pk_X || 0x5c2e2f2f5e5c)`

This uses the draft's combiner, **not** its seed-based key generation, wire API, or HPKE integration. It is not a conformant X-Wing implementation. The envelope, transcript and key handling are KryptWeave research design, not an IETF standard. No claimed proof for the whole construction.

Define `frame(parts...) = concat(uint32_be(len(part)) || part for each part)`. The authenticated transcript is:

```
frame(UTF8("kryptweave/kwq1/ml-kem-768+x25519/hkdf-sha384/aes-256-gcm"),
      recipient_ml_kem_spki_der, recipient_raw_x25519_public_key,
      ml_kem_ciphertext, ephemeral_raw_x25519_public_key, UTF8(context))
```

`key = HKDF-SHA384(IKM=combined, salt=empty, info=SHA384(transcript), L=32)`.

AES-256-GCM uses the transcript as AAD and a fresh 12-byte random nonce with a 16-byte tag. The textual envelope is `kwq1.kem.ep.iv.ct.tag`, with canonical unpadded base64url fields, respectively 1088, 32, 12, 0..16777216 and 16 bytes. Context is a nonempty well-formed UTF-8 string of at most 1024 bytes and supplied out of band. The format does not negotiate algorithms. No fallback to `kws1` or Go `kw1`. Node SPKI serialization is part of this experimental format; cross-provider canonicalization has not been validated. Sender authentication, replay protection, forward secrecy against compromise of both recipient keys, and public-key distribution are not provided.

## kwd1 signature format

Native pure ML-DSA-65 signs `frame(UTF8("kryptweave/kwd1/ml-dsa-65"), UTF8(context), message)`. Output: `kwd1.` followed by canonical unpadded base64url of the 3309-byte signature. The signature binds the message and context but not identity unless the verifier obtains an authentic public key. This is a standalone ML-DSA profile; no Ed25519 hybrid signature is implemented. Use separate encryption and signing keys. This framing is not a standardized signature container. Malformed signatures return false; an unavailable runtime throws at the API guard. Do not rely on the API as your only authorization or replay check.

## Operational constraints

KeyObjects can be exported and imported with Node SPKI/PKCS#8 interfaces; the SDK has no persistent key store. Store both private components using secure managed key storage, avoid plaintext exports and never log them. Context must be derived from trusted application state. No streaming; 16 MiB data limit. Synchronous calls block the event loop: isolate and rate-limit untrusted workloads. Secret buffer wiping is best-effort, not a memory-erasure guarantee. Only use synthetic data until independent review, vectors, interoperability and threat-model validation are complete.

## References

- Node.js crypto API: https://nodejs.org/download/release/v24.11.1/docs/api/crypto.html
- ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- KEM usage: https://csrc.nist.gov/pubs/sp/800/227/final
- X-Wing combiner, draft revision 11: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/
