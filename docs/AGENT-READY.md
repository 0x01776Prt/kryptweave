# Agent Ready (experimental)

From a reviewed checkout with installed dependencies:

```sh
/path/to/kryptweave/kryptweave check /path/to/project
/path/to/kryptweave/kryptweave check /path/to/project --json
/path/to/kryptweave/kryptweave agent-setup /path/to/project
```

`check` returns 0 only when a valid existing policy, bounded nonempty scan, configured findings threshold and required local PQ capability pass. It returns 2 for review-required results, 1 for operation/argument errors. Missing policy is never green, even for a clean source fixture. Findings are prioritized, the first 20 are shown, and the full audit remains available via `audit --json`. Commands in `next` are argv relative to the selected project; they are suggestions, never executed. Medium/info findings may remain with a standard high threshold. Exclusions, dynamic code and heuristic limitations remain. No source snippets or secret values are intentionally returned; filenames may be sensitive.

`agent-setup` starts only the trusted local KryptWeave CLI, performs the 2025-11-25 initialize/initialized/tools/list exchange, and makes a real read-only rule-list call. It checks the eight expected read-only tools. It then prints generic stdio config and a POSIX Claude Code local-scope registration command, with separate list/remove argv. No client is launched or configured automatically. Review the project path, the installed server and data sharing before running the registration command. Do not commit the absolute paths or overwrite existing configurations. Start a new compatible client session and verify tool discovery there; the local probe is not evidence of host compatibility. The existing initialization-based protocol is supported; newer MCP protocol revisions are not certified. ChatGPT web does not gain access to a local stdio process simply by running this command.

Suggested agent task: call `security_check`, explain blockers and ask before modifying the application. Never suppress findings or weaken policies to obtain a green result. After approved edits, re-run the same check and application tests. For full details use `audit_crypto`, `sentinel_review` (requires a policy), or `generate_migration`. No key operations or source writes are exposed by MCP.

Local single-user trusted project only; do not select home, filesystem root or a hostile concurrently modified directory. See SECURITY.md. Experimental; use synthetic data only.
