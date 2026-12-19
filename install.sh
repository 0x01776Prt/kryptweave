#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
cd "$ROOT"
# Prefer installed Node 24 when the current Node has no native PQ support.
if command -v brew >/dev/null 2>&1; then
  if ! node -e 'process.exit(Number(process.versions.node.split(".")[0])>=24?0:1)' 2>/dev/null; then
    PREFIX="$(brew --prefix node@24 2>/dev/null || true)"
    if [[ -n "$PREFIX" && -x "$PREFIX/bin/node" ]]; then export PATH="$PREFIX/bin:$PATH"; fi
  fi
fi
if ! node -e 'process.exit(Number(process.versions.node.split(".")[0])>=22?0:1)' 2>/dev/null || ! command -v npm >/dev/null 2>&1; then
  printf '%s\n' 'Node.js >=22 and npm required; Node 24 with native PQ recommended.'
  if [[ "$(uname -s)" == Darwin ]] && command -v brew >/dev/null 2>&1 && [[ -t 0 && $# -eq 0 ]]; then
    read -r -p 'Install Node 24 via Homebrew? [y/N] ' answer
    if [[ "$answer" == y || "$answer" == Y ]]; then
      brew install node@24
      export PATH="$(brew --prefix node@24)/bin:$PATH"
    else exit 2; fi
  else
    printf '%s\n' 'Install Node 24 using your trusted system package manager, then rerun.'
    exit 2
  fi
fi
exec node "$ROOT/tools/setup.mjs" "$@"
