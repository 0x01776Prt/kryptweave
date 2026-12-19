# Autopilot (experimental)

Run `./kryptweave autopilot /path/to/project` or choose terminal option 27. It combines existing bounded source analysis, framework and Prisma field hints, policy status and integration bundle preview. `--json` returns a structured plan. Preview exits zero when generated successfully, not when a security gate passes. Use `protect` for enforcement.

Choose a stack (`--stack=auto|node|python|both`) and proposed policy (`--profile=standard|strict|pq`). Existing policies are never replaced. With the exact preview ID, `--stage=policy --expect=ID` creates only a missing policy. Generate a fresh preview before `--stage=integration --expect=ID`, which creates only the existing integration bundle. Reuse the same options used to generate the preview. The integration stage requires a valid policy, nonempty bounded scan without known incompleteness, readable metadata and a supported stack. Findings can still be present; staging is not deployment or a passed policy. Existing bundle directories are never replaced.

Manually review helpers, provision managed keys, wire authorized server-side code and run application tests. No database connection, migration, dependency installation, code rewriting or CI activation is performed. Plan IDs detect changes to displayed plan and metadata; they are not signatures or hashes of every source byte. Concurrent hostile filesystem edits are outside the threat model. Reports may contain sensitive paths. No production data or secrets. See SECURITY.md and INTEGRATION.md.

## Security boundary

Autopilot calls the existing scanner and integration preview, with a consistency check over scan counts and coverage. This does not guarantee a stable filesystem snapshot. It deliberately permits staging when findings are present, but the policy gate remains failed. The terminal and CLI do not grant write access to MCP clients.
