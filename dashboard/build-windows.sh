#!/usr/bin/env bash
set -euo pipefail

dashboard="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
architecture="${1:-amd64}"
case "$architecture" in
  amd64|arm64) ;;
  *) printf 'Use amd64 or arm64.\n' >&2; exit 2 ;;
esac
output="${2:-$dashboard/../../NetSwarm.exe}"
if [[ "$output" != /* ]]; then output="$PWD/$output"; fi
cd "$dashboard"
CGO_ENABLED=0 GOOS=windows GOARCH="$architecture" "${NETSWARM_GO:-go}" build \
  -trimpath -ldflags '-H windowsgui' -o "$output" .
