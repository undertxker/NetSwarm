#!/usr/bin/env bash
set -euo pipefail

dashboard="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
output="$(cd -- "$dashboard/../.." && pwd)"
workspace="$(dirname -- "$output")"
project="$(dirname -- "$dashboard")"
bundle="${1:-$output/NetSwarm.app}"
contents="$bundle/Contents"
developer_dir="$(xcode-select -p)"
if [[ -z "${SDKROOT:-}" && -d "$developer_dir/SDKs/MacOSX.sdk" ]]; then
  export SDKROOT="$developer_dir/SDKs/MacOSX.sdk"
fi
mkdir -p "$contents/MacOS" "$contents/Resources"

swiftc -target "$(uname -m)-apple-macos12.0" -O "$dashboard/macos/NetSwarm.swift" -o "$contents/MacOS/NetSwarm"
cp "$dashboard/index.html" "$dashboard/lab_bridge.py" "$dashboard/agent_bridge.py" "$project/agents.py" "$project/defender.py" "$project/openwrt_audit.py" "$project/transit_lab.py" "$project/probe.py" "$contents/Resources/"
cp "$project/netwire.py" "$project/wire_relay.py" "$project/cisco_switch.py" "$contents/Resources/"
cp "$dashboard/keenetic_agent.py" "$contents/Resources/"
example="$project/results/demo.6YKAiAos"
mkdir -p "$contents/Resources/agent-example"
cp "$example/probes.jsonl" "$example/route-before.txt" "$example/route-backup.txt" "$example/route-after.txt" \
  "$contents/Resources/agent-example/"
cp "$dashboard/macos/mac-vendors.json" "$contents/Resources/"
duel="$project/lab/agent-stand"
mkdir -p "$contents/Resources/duel"
cp "$duel/duel.html" "$duel/replays/history.json" "$duel/replays/control.json" "$contents/Resources/duel/"
cp "$dashboard/macos/Info.plist" "$contents/Info.plist"
if [[ "${NETSWARM_PORTABLE:-0}" == "1" ]]; then
  /usr/libexec/PlistBuddy -c 'Delete :NetSwarmWorkspace' "$contents/Info.plist"
  /bin/rm -rf -- "$contents/Resources/agent-runtime"
else
  /usr/libexec/PlistBuddy -c "Set :NetSwarmWorkspace $workspace" "$contents/Info.plist"
  runtime="$workspace/work/agents-runtime"
  server="$runtime/llama/llama-b12815/llama-server"
  weights="$runtime/qwen2.5-3b-instruct-q4_k_m.gguf"
  if [[ -x "$server" && -r "$weights" ]]; then
    bundled_runtime="$contents/Resources/agent-runtime"
    /usr/bin/ditto "$(dirname -- "$server")" "$bundled_runtime"
    /bin/cp -c "$weights" "$bundled_runtime/" || /bin/cp "$weights" "$bundled_runtime/"
  fi
fi
/usr/bin/codesign --force --sign - "$bundle"
