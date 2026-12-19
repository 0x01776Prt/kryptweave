# Continuous protection (experimental)

## Guided use

Run `bash install.sh` and choose a profile. At the terminal workspace choose option 1 to select a specific trusted project (not home or filesystem root), then option 14 to preview and explicitly create a policy if one is missing. Option 17 begins foreground periodic scans. Choose seconds (1–3600, default 3) and count (0–10000, 0 means continuous). Ctrl+C returns to the workspace. The scanner never edits the selected project. Review findings and apply changes separately with the existing approval mechanism.

## Automation

```sh
./kryptweave watch /path/to/project --interval=3
./kryptweave protect /path/to/project --watch --cycles=5 --interval=2 --json
./kryptweave watch /path/to/project --cycles=5 --stop-on-fail
```

Both watch commands require an existing policy. The first scan runs immediately. Subsequent scans wait at least the configured interval *after* the previous scan completes. Full bounded scans are repeated (not file-system events), with no parallel scans. Every cycle emits an event; `changed` indicates a different scan report, not a guarantee of source changes. JSON Lines contains the policy, checks, stats and findings or a generic error. It may contain sensitive paths; keep reports local unless explicitly reviewed.

For a finite run, exit status is the latest cycle: 0 = gate passed, 1 = operation error, 2 = gate failed. `--stop-on-fail` stops at the first failed/error cycle and returns its status. Ctrl+C or SIGTERM stops after the current synchronous scan, if any, and returns 130 in CLI mode. A replaced selected root stops watch with an operation error. Missing or invalid policy emits an error (continuous mode can recover if the policy is restored). No daemon, scheduled service or auto-remediation. A scan can miss short-lived changes or unsupported/excluded files. Do not use watch as a runtime protection boundary.

## Comparison and AI

`./kryptweave compare [--json]` measures SHA-256 and SHA3-256 digests, RSA-3072-PSS and Ed25519 signing/verification, plus ML-DSA-65 through the experimental `kwd1` SDK when native PQ is available. All use a synthetic 4096-byte payload, warmup and 100 measured repetitions. Key generation is excluded, verification includes checking the result, and the SDK signature includes context framing. Signature lengths are raw bytes, not encoded wire lengths. Results are local microbenchmarks, not a security ranking or a like-for-like guarantee of security level. Use `lab bench` for AES-GCM and hybrid encryption timings.

`./kryptweave ai /path/to/project` prints read-only MCP configuration and suggested agent instructions. Copy them into a compatible assistant yourself; no assistant settings are changed and no external service is contacted by this command. Review that assistant's data handling independently.

## Optional user-local command (macOS/Linux)

```sh
./kryptweave install-global          # preview
./kryptweave install-global --apply  # create ~/.local/bin/kryptweave
export PATH="$HOME/.local/bin:$PATH" # current terminal only
kryptweave --version
kryptweave menu /path/to/project
```

The link points to the exact installed checkout's executable Node CLI, not a copied binary. It requires Node >=22 on PATH; full PQ needs a compatible native provider. It refuses existing unrelated files or other-version links and linked parent directories. It does not edit shell startup files, use sudo, or install system-wide. Uninstall with `./kryptweave uninstall --apply` from the owning checkout; only that exact link is removed, not the SDK, source, data or keys. To switch versions, explicitly remove the previous checkout's link first. Moving or deleting the checkout breaks the link. Automatic updating, doctor repair and Windows installer remain out of scope.
