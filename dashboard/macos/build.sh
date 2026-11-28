#!/usr/bin/env bash
set -euo pipefail

dashboard="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
output="$(cd -- "$dashboard/../.." && pwd)"
workspace="$(dirname -- "$output")"
bundle="${1:-$output/NetSwarm.app}"
contents="$bundle/Contents"
developer_dir="$(xcode-select -p)"
if [[ -z "${SDKROOT:-}" && -d "$developer_dir/SDKs/MacOSX.sdk" ]]; then
  export SDKROOT="$developer_dir/SDKs/MacOSX.sdk"
fi
mkdir -p "$contents/MacOS" "$contents/Resources"

swiftc -target "$(uname -m)-apple-macos12.0" -O "$dashboard/macos/NetSwarm.swift" -o "$contents/MacOS/NetSwarm"
cp "$dashboard/index.html" "$dashboard/lab_bridge.py" "$contents/Resources/"
cp "$dashboard/macos/mac-vendors.json" "$contents/Resources/"
cp "$dashboard/macos/Info.plist" "$contents/Info.plist"
if [[ "${NETSWARM_PORTABLE:-0}" == "1" ]]; then
  /usr/libexec/PlistBuddy -c 'Delete :NetSwarmWorkspace' "$contents/Info.plist"
else
  /usr/libexec/PlistBuddy -c "Set :NetSwarmWorkspace $workspace" "$contents/Info.plist"
fi
/usr/bin/codesign --force --sign - "$bundle"
