#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
topology="$root/lab/netswarm.clab.yml"
r1=clab-netswarm-r1
client=clab-netswarm-client
server_ip=10.77.4.2
primary_gateway=10.77.12.2
backup_gateway=10.77.13.2

usage() {
  printf '%s\n' 'Usage: ./lab.sh {doctor|up|status|watch|demo|down}'
}

doctor() {
  if [[ "$(uname -s)" != Linux ]]; then
    printf '%s\n' 'Run the lab in a Linux VM or on a Linux host.' >&2
    return 1
  fi
  local dependency
  for dependency in docker containerlab python3; do
    if ! command -v "$dependency" >/dev/null; then
      printf 'Missing dependency: %s\n' "$dependency" >&2
      return 1
    fi
  done
  docker info --format 'Docker daemon: {{.ServerVersion}} ({{.Architecture}})'
  containerlab version
  python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || {
    printf '%s\n' 'Python 3.9+ is required.' >&2
    return 1
  }
}

route() {
  docker exec "$r1" ip -4 route get "$server_ip"
}

healthy() {
  docker exec "$client" python /app/probe.py watch --target "$server_ip" \
    --count 1 --require-success
}

wait_path() {
  local gateway=$1
  local attempt
  for ((attempt = 0; attempt < 30; attempt++)); do
    if route 2>/dev/null | grep -Fq "via $gateway " && healthy >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  printf 'No healthy path through %s after 30 attempts.\n' "$gateway" >&2
  return 1
}

watch() {
  docker exec "$client" python /app/probe.py watch --target "$server_ip" "$@"
}

demo() (
  wait_path "$primary_gateway"
  mkdir -p "$root/results"
  run_dir="$(mktemp -d "$root/results/demo.XXXXXXXX")"
  printf 'Results: %s\n' "$run_dir"
  route > "$run_dir/route-before.txt"

  monitor_pid=
  link_changed=0
  cleanup() {
    if [[ "$link_changed" == 1 ]] && ! docker exec "$r1" ip link set dev eth1 up; then
      printf '%s\n' 'Could not restore lab link. Run: docker exec clab-netswarm-r1 ip link set dev eth1 up' >&2
    fi
    if [[ -n "$monitor_pid" ]]; then
      kill "$monitor_pid" 2>/dev/null || true
      wait "$monitor_pid" 2>/dev/null || true
    fi
    if [[ ${EUID} == 0 && -n ${SUDO_UID:-} && -n ${SUDO_GID:-} ]]; then
      chown -R -- "$SUDO_UID:$SUDO_GID" "$run_dir"
    fi
  }
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  watch --count 160 > "$run_dir/probes.jsonl" &
  monitor_pid=$!
  for ((attempt = 0; attempt < 20; attempt++)); do
    [[ -s "$run_dir/probes.jsonl" ]] && break
    sleep 0.25
  done
  if [[ ! -s "$run_dir/probes.jsonl" ]]; then
    printf '%s\n' 'Monitor failed to start.' >&2
    return 1
  fi

  link_changed=1
  printf 'primary_link_down_command_utc=%s\n' "$(date -u +%FT%TZ)" > "$run_dir/markers.txt"
  docker exec "$r1" ip link set dev eth1 down
  wait_path "$backup_gateway"
  route > "$run_dir/route-backup.txt"
  sleep 2

  printf 'primary_link_up_command_utc=%s\n' "$(date -u +%FT%TZ)" >> "$run_dir/markers.txt"
  docker exec "$r1" ip link set dev eth1 up
  link_changed=0
  wait_path "$primary_gateway"
  route > "$run_dir/route-after.txt"
  wait "$monitor_pid"
  monitor_pid=
  python3 "$root/probe.py" summary "$run_dir/probes.jsonl" | tee "$run_dir/summary.json"
)

case "${1:-}" in
  doctor) doctor ;;
  up) doctor; containerlab deploy -t "$topology"; wait_path "$primary_gateway"; healthy ;;
  status) docker exec "$r1" vtysh -c 'show ip ospf neighbor'; route; healthy ;;
  watch) shift; watch "$@" ;;
  demo) demo ;;
  down) containerlab destroy -t "$topology" ;;
  *) usage >&2; exit 2 ;;
esac
