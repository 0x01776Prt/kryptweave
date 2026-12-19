# Contributing

KryptWeave is an experimental cryptography developer toolkit. Review `SECURITY.md` before testing. Use synthetic data only and report vulnerabilities privately once the maintainer has configured the disclosure channel.

Use a separate branch. Install with `bash install.sh --profile=full --yes --no-menu` on macOS or Linux with required runtimes available. Run `npm test` and the relevant SDK tests. Run the full release gate before proposing a release. Include actual results and clearly identify skipped tests. Do not invent cryptographic primitives or silently change existing wire formats. Keep changes small and explain the threat model and migration implications. Do not commit secrets, generated reports, dependency directories or private signing keys.
