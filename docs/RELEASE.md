# Maintainer release checklist — v0.30.0 Sovereign experimental preview

1. Review the MIT license and copyright attribution. Confirm the GitHub owner/repository and private vulnerability-reporting channel are correct. No maintainer signing identity is established by this source bundle. Check npm/PyPI names before any registry publication. Keep `private: true` until a separate approved registry release.
2. On the maintainer's Mac, run `bash install.sh --profile=full --yes --no-menu`. Expect 176 Node tests with a native PQ runtime, and 15 release regression groups. Review actual failures; do not bypass a gate. Full regression is not a security certification.
3. Confirm `npm run release:package`; review `git status`, ignored paths, staged files, dependency advisories, license obligations and the actual archive. Never commit keys, .env, virtual environments, local journals, reports, or node_modules. Verify GitHub Actions in the real repository before making a preview release.
4. Run `npm run sovereign:demo`; the outer gate must pass, the deliberately failing candidate and comparison must remain blocked, all six IMMUNE variants must be detected and native EVOLVE must verify. The bundled controls are not independent benchmarks.
5. GitHub publication is separate from installation. Review the clean merged commit and its CI, then publish explicitly under a new experimental prerelease tag after approval. Preserve previous tags and assets. Do not claim production readiness, certified PQ security, or independent audit. Source distribution is separate from npm/PyPI; set the real Go module paths before advertising remote `go get`.

## Publish from the reviewed merged commit

Use a clean `main` checkout at the exact remote commit, check the successful push CI for that SHA, and run the local full regression. Create a new annotated `v0.30.0` tag only after review. Export source using `git archive --format=zip --prefix=kryptweave-v0.30/ -o /path/kryptweave-v0.30.zip HEAD`; do not zip a working directory or local dependencies. Inspect the tracked file inventory for secrets and generated artifacts before creating the archive. Generate and verify a new checksum manifest. Draft a GitHub **prerelease**, verify the tag, uploaded bytes, notes, and private security-reporting channel, then publish explicitly. Never move or overwrite v0.14.0, v0.20.0, or a preexisting v0.30.0 tag/asset. A checksum manifest is not a signature; an annotated Git tag is not necessarily a signed tag.

## Offline artifact verification

Commands are run from the trusted source checkout. Replace the archive path with the actual archive. Keep the basename unchanged. A checksum manifest downloaded from the same untrusted source is not an authenticity guarantee.

```sh
node tools/release-artifact.mjs manifest /path/kryptweave-v0.30.zip /path/kryptweave-v0.30.manifest.json
./kryptweave release-verify /path/kryptweave-v0.30.zip /path/kryptweave-v0.30.manifest.json
```

Maintainer-only optional signing (use your own securely managed Ed25519 key outside the repository):

```sh
node tools/release-artifact.mjs sign /path/kryptweave-v0.30.manifest.json /secure/maintainer-private.pem /path/kryptweave-v0.30.sig
./kryptweave release-verify /path/kryptweave-v0.30.zip /path/kryptweave-v0.30.manifest.json /trusted/maintainer-public.pem /path/kryptweave-v0.30.sig
```

The tool signs a canonical UTF-8 JSON serialization with newline, in the field order `schema`, `name`, `bytes`, `sha256`; the signature is 64 raw bytes. It supports regular single-link artifacts up to 64 MiB. It does not extract archives, establish trust, fetch updates, prevent rollback to an old signed artifact, or guarantee a file cannot be replaced after verification. Verify with a trusted existing verifier before executing a new download. Do not send a private signing key to anyone or store it with the release. No maintainer key or signature is included in the supplied preview.

## Local upgrade and rollback

Install a new trusted release beside the old directory and run its tests. If you installed the optional user-local link, use the old checkout's `./kryptweave uninstall --apply` to remove its own link only, then the new checkout's `./kryptweave install-global --apply`. To roll back, reverse the steps. No auto-download, auto-execution, deletion of old versions, or automatic application-data migration. Keep both directories until validation succeeds. A shell may need `export PATH="$HOME/.local/bin:$PATH"`. No Windows installer is claimed.
