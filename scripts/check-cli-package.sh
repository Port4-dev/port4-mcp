#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:?Usage: bash scripts/check-cli-package.sh OUTPUT_DIRECTORY}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

package="$root/packages/port4-mcp"
version="$(node -p 'require(process.argv[1]).version' "$package/package.json")"
npm pack --ignore-scripts --pack-destination "$out" "$package"
tarball="$out/port4-mcp-$version.tgz"
npm install --prefix "$tmp" --ignore-scripts --omit=peer --no-audit --no-fund "$tarball"
cli="$tmp/node_modules/.bin/port4-mcp"
test "$("$cli" --version)" = "port4-mcp v$version"
"$cli" --self-test
