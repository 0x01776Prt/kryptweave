# Bounded source intelligence (v0.20)

The existing JavaScript/TypeScript AST scanner now follows selected earlier, unique top-level `const` bindings, including simple chains and TypeScript wrappers. It does not evaluate project code, resolve modules or fetch dependencies. The same findings flow into audit, Sentinel, Autopilot, candidate CBOM and read-only MCP. No new command or policy format is needed.

```js
import { createHash } from 'node:crypto';
const algorithm = 'sha256';
const digest = createHash(algorithm);
const input = request.body.password;
digest.update(input); // candidate KW002; inventory KW008
```

Ordinary SHA-256 checksum use remains informational. Other existing rules can identify candidate fixed IVs, embedded key literals and disabled TLS options through simple aliases. Reports include fixed rule metadata and allowlisted algorithm labels, not matching values or arbitrary source strings.

```sh
./kryptweave audit /path/to/trusted/project --json
./kryptweave sentinel /path/to/trusted/project --format=json
./kryptweave cbom /path/to/trusted/project
npm run test:intelligence
```

Sentinel requires a previously reviewed project policy. The existing coverage and policy gates still apply, including high findings from test/example paths. AutoFix remains restricted to its previous recognized TLS patterns; an alias-derived finding does not expand the write surface.

## Limits

- Bounded AST passes (250,000 visited nodes per pass), at most 12 alias-resolution steps and limited wrapper/ancestor walks. File and finding limits remain unchanged.
- No propagation through nested scopes, dynamic calls, mutable bindings, imports across files or ambiguous names. The scanner may miss valid references, including renamed imports when another binding has the same name anywhere in the file.
- Name-based password and method hints are not semantic or runtime facts. A `const` object or buffer can still be mutated. No complete control-flow, taint, object-mutation or alias analysis is performed. Unsupported patterns can be missed even when scan limits were not exceeded.
- No changes to wire formats, crypto providers, key custody or the MCP write boundary. Use trusted project trees and synthetic data; independent review remains outstanding.
