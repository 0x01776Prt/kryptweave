export const rules = [
  ['KW001','high',/\b(?:encryption[_-]?key|private[_-]?key|secret[_-]?key|aes[_-]?key)\s*[:=]\s*["'`][^"'`\r\n]{8,}["'`]/i,'Possible embedded key','Move key to a managed secret store; rotate any exposed key and review history.'],
  ['KW002','high',/(?:createHash\s*\(\s*['"]sha-?256['"]\s*\)\s*\.update\s*\(\s*\w*pass(?:word|wd)?\w*|\bsha256\s*\(\s*(?:\w*pass(?:word|wd)?\w*)\b)/i,'Possible fast password hash','Use Argon2id or appropriately configured scrypt; migrate on successful authentication.'],
  ['KW003','high',/\b(?:aes-(?:128|192|256)-ecb|des-ede3|rc4)\b/i,'Legacy or unsafe cipher mode','Review usage; migrate data with authenticated encryption, preserving old decryption until verified.'],
  ['KW004','medium',/\bMath\.random\s*\(|\brandom\.random\s*\(/,'Non-cryptographic randomness','Use a cryptographic RNG for keys, secrets, tokens and nonces; ordinary UI randomness is fine.'],
  ['KW005','medium',/\b(?:md5|sha-?1)\b/i,'Legacy digest inventory','Review security-sensitive uses; non-security checksums may be acceptable.'],
  ['KW006','info',/\b(?:RSA|RS256|rsa\.|RSA_PKCS1\w*)\b/i,'RSA inventory','Review signature versus key establishment and protocol-specific PQ migration.'],
  ['KW007','info',/\b(?:ECDSA|ECDH|X25519|Ed25519|ES256)\b/i,'Classical public-key inventory','Review exposure to future quantum attacks and interoperability requirements.'],
  ['KW008','info',/\bsha[-_]?256\b/i,'SHA-256 inventory','General SHA-256 hashing remains appropriate in many contexts; do not replace blindly.'],
  ['KW009','high',/\b(?:iv|nonce)\s*[:=]\s*(?:Buffer\.alloc\s*\(\s*(?:12|16)\s*\)|["'`][0-9a-f]{12,}["'`])/i,'Possible fixed nonce or IV','Confirm uniqueness per key; use the protocol-specific nonce generation mechanism.'],
  ['KW010','high',/\b(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["'])/,'Possible disabled TLS verification','Restore certificate validation; use trusted CA configuration for development.'],
  ['KW011','info',/\b(?:ML[-_]?KEM|ML[-_]?DSA|X[-_]?Wing)\b/i,'Post-quantum inventory','Verify real implementation, parameter set, interoperability and key handling.'],
  ['KW012','info',/\b(?:aes-(?:128|192|256)-gcm|AESGCM)\b/i,'AES-GCM inventory','Review nonce uniqueness, key management and authenticated decryption.'],
  ['KW013','info',/\bsha3[-_](?:224|256|384|512)\b/i,'SHA-3 inventory','Review digest purpose and parameters.'],
  ['KW014','info',/\b(?:scrypt(?:Sync)?|argon2(?:id|i|d)?)\b/i,'Password KDF inventory','Review salt, cost parameters, rate limits and migration.']
].map(([id,severity,pattern,title,guidance]) => ({id,severity,pattern,title,guidance}));
