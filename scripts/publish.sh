#!/usr/bin/env bash
# Publish all @ligma/* packages to npm, in dependency order.
# Uses `bun publish` because it rewrites workspace:* -> real versions (npm won't).
# Requires: `npm login` (or an NPM_TOKEN in ~/.npmrc) and the `ligma` npm org.
set -euo pipefail

cd "$(dirname "$0")/.."

# Fresh build so dist/ is current (dist is gitignored; files:["dist"] ships it).
for p in core storage-sql email email-smtp react gateway cli; do
  ( cd "packages/$p" && bunx tsup >/dev/null && [ "$p" = "gateway" ] && bun run build:client >/dev/null || true )
done

# Dependency order: core first, then adapters/react, then gateway, then cli.
ORDER="core storage-sql email email-smtp react gateway cli"

for p in $ORDER; do
  echo "── publishing @ligma/$p ──"
  ( cd "packages/$p" && bun publish --access public "$@" )
done

echo "✓ all @ligma/* packages published"
