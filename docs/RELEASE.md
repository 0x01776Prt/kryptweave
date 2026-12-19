# Maintainer release checklist — v0.20.0 Evolution development candidate

1. Review the MIT license and copyright attribution. Confirm the GitHub owner/repository and private vulnerability-reporting channel are correct. No maintainer signing identity is established by this source bundle. Check npm/PyPI names before any registry publication. Keep `private: true` until a separate approved registry release.
2. On the maintainer's Mac, run `bash install.sh --profile=full --yes --no-menu`. Expect 141 Node tests with a native PQ runtime, and 14 release regression groups. Review actual failures; do not bypass a gate. Full regression is not a security certification.
3. Confirm `npm run release:package`; review `git status`, ignored paths, staged files, dependency advisories, license obligations and the actual archive. Never commit keys, .env, virtual environments, local journals, reports, or node_modules. Verify GitHub Actions in the real repository before making a preview release.
4. GitHub publication is separate from installation. Review the clean merged commit and its CI, then publish explicitly under a new experimental prerelease tag after approval. Preserve previous tags and assets. Do not claim production readiness, certified PQ security, or independent audit. Source distribution is separate from npm/PyPI; set the real Go module paths before advertising remote `go get`.

## Offline artifact verification

Commands are run from the trusted source checkout. Replace the archive path with the actual archive. Keep the basename unchanged. A checksum manifest downloaded from the same untrusted source is not an authenticity guarantee.

```sh
node tools/release-artifact.mjs manifest /path/kryptweave-v0.20.zip /path/kryptweave-v0.20.manifest.json
./kryptweave release-verify /path/kryptweave-v0.20.zip /path/kryptweave-v0.20.manifest.json
```

Maintainer-only optional signing (use your own securely managed Ed25519 key outside the repository):

```sh
node tools/release-artifact.mjs sign /path/kryptweave-v0.20.manifest.json /secure/maintainer-private.pem /path/kryptweave-v0.20.sig
./kryptweave release-verify /path/kryptweave-v0.20.zip /path/kryptweave-v0.20.manifest.json /trusted/maintainer-public.pem /path/kryptweave-v0.20.sig
```

The tool signs a canonical UTF-8 JSON serialization with newline, in the field order `schema`, `name`, `bytes`, `sha256`; the signature is 64 raw bytes. It supports regular single-link artifacts up to 64 MiB. It does not extract archives, establish trust, fetch updates, prevent rollback to an old signed artifact, or guarantee a file cannot be replaced after verification. Verify with a trusted existing verifier before executing a new download. Do not send a private signing key to anyone or store it with the release. No maintainer key or signature is included in the supplied preview.

## Local upgrade and rollback

Install a new trusted release beside the old directory and run its tests. If you installed the optional user-local link, use the old checkout's `./kryptweave uninstall --apply` to remove its own link only, then the new checkout's `./kryptweave install-global --apply`. To roll back, reverse the steps. No auto-download, auto-execution, deletion of old versions, or automatic application-data migration. Keep both directories until validation succeeds. A shell may need `export PATH="$HOME/.local/bin:$PATH"`. No Windows installer is claimed.
