"""Observe the NetSwarm topology and control the built-in experiment from Linux."""

import fcntl
import json
import os
import pwd
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

NODES = ("client", "r1", "r2", "r3", "r4", "server")
LINKS = {
    "client-r1": ("client:eth1", "r1:eth3"),
    "r1-r2": ("r1:eth1", "r2:eth1"),
    "r2-r4": ("r2:eth2", "r4:eth1"),
    "r1-r3": ("r1:eth2", "r3:eth1"),
    "r3-r4": ("r3:eth2", "r4:eth2"),
    "r4-server": ("r4:eth3", "server:eth1"),
}
HOST_ENDPOINTS = {
    "client": ("10.77.1.2/24", "10.77.4.0/24", "10.77.1.1"),
    "server": ("10.77.4.2/24", "10.77.1.0/24", "10.77.4.1"),
}
STATE_DIR = Path("/run/netswarm-control")
STATE_FILE = STATE_DIR / "state.json"
NODE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")


def run(*args, timeout=4):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def container(name):
    return "clab-netswarm-" + name


def node_state():
    result = run("docker", "ps", "-a", "--no-trunc", "--format", "{{.Names}} {{.State}} {{.ID}}")
    if result.returncode:
        raise RuntimeError(result.stderr.strip())
    states = {}
    for line in result.stdout.splitlines():
        name, state, instance = line.split()
        states[name] = (state, instance)
    return states


def experiment_state(states):
    instances = {name: states[container(name)][1] for name in NODES if container(name) in states}
    try:
        state = json.loads(STATE_FILE.read_text())
    except (FileNotFoundError, PermissionError, ValueError):
        state = {}
    if state.get("instances") != instances:
        return {"instances": instances, "links": [], "nodes": [], "manualPorts": []}
    state.setdefault("manualPorts", [])
    return state


def inspect_ports(name):
    result = run("docker", "exec", container(name), "ip", "link", "show")
    ports = {}
    if result.returncode == 0:
        pattern = r"^(\d+): ([^:@]+)(?:@if(\d+)|@[^:]+)?: <([^>]+)>"
        for index, port, peer, flags in re.findall(pattern, result.stdout, re.M):
            ports[name + ":" + port] = (set(flags.split(",")), int(index), int(peer) if peer else None)
    return ports


def observed_links(interfaces):
    peers = {}
    for key, (_, index, peer) in interfaces.items():
        if peer is not None and not key.endswith(":eth0"):
            peers.setdefault((index, peer), []).append(key)
    observed = []
    for (index, peer), local in peers.items():
        remote = peers.get((peer, index), [])
        if len(local) == len(remote) == 1 and local[0] < remote[0] and local[0].split(":")[0] != remote[0].split(":")[0]:
            observed.append([local[0], remote[0]])
    return sorted(observed)


def ipv4_addresses(name):
    result = run("docker", "exec", container(name), "ip", "-o", "-4", "addr", "show")
    addresses = {}
    if result.returncode == 0:
        for port, address in re.findall(r"^\d+:\s+([^ @]+)(?:@\S+)?\s+inet\s+(\S+)", result.stdout, re.M):
            addresses.setdefault(name + ":" + port, []).append(address)
    return addresses


def observed_route(links, ports, addresses):
    source, target = "client", "10.77.4.2"
    peers = {local: remote for a, b in links for local, remote in ((a, b), (b, a))}
    current = source
    visited = []
    hops = []
    while current not in visited:
        visited.append(current)
        if any(address.split("/")[0] == target for port, values in addresses.items()
               if port.startswith(current + ":") for address in values):
            return {"nodes": visited, "links": hops, "target": target}
        if not any(port.startswith(current + ":") for port in peers):
            break
        result = run("docker", "exec", container(current), "ip", "-4", "route", "get", target)
        if result.returncode:
            break
        egress = re.search(r"\bdev (\S+)", result.stdout)
        local = current + ":" + egress.group(1) if egress else None
        remote = peers.get(local)
        if not remote or not ports.get(local) or not ports.get(remote):
            break
        via = re.search(r"\bvia (\S+)", result.stdout)
        if via and via.group(1) not in {address.split("/")[0] for address in addresses.get(remote, [])}:
            break
        hops.append(sorted((local, remote)))
        current = remote.split(":", 1)[0]
    return None


def snapshot():
    states = node_state()
    prefix = container("")
    names = {key[len(prefix):] for key in states if key.startswith(prefix) and NODE_NAME.fullmatch(key[len(prefix):])}
    nodes = {name: states[container(name)][0] == "running" for name in sorted(names)}
    ports, admin_ports, interfaces, addresses = {}, {}, {}, {}
    unreadable = []
    for name, running in nodes.items():
        if not running:
            continue
        try:
            observed = inspect_ports(name)
            if not observed:
                unreadable.append(name)
            interfaces.update(observed)
            addresses.update(ipv4_addresses(name))
        except subprocess.TimeoutExpired:
            unreadable.append(name)
    for port, (flags, _, _) in interfaces.items():
        admin_ports[port] = "UP" in flags
        ports[port] = admin_ports[port] and "LOWER_UP" in flags
    links = observed_links(interfaces)
    route, probe = None, None
    try:
        route = observed_route(links, ports, addresses)
    except subprocess.TimeoutExpired:
        pass
    if nodes.get("client"):
        try:
            health = run("docker", "exec", container("client"), "python", "/app/probe.py", "watch",
                         "--target", "10.77.4.2", "--count", "1", "--require-success")
            probe = json.loads(health.stdout)
        except (ValueError, subprocess.TimeoutExpired):
            pass
    state = experiment_state(states)
    return {"nodes": nodes, "ports": ports, "adminPorts": admin_ports,
            "controls": {kind: state[kind] for kind in ("links", "nodes", "manualPorts")},
            "observedLinks": links, "addresses": addresses, "unreadable": sorted(set(unreadable)),
            "route": route, "probe": probe,
            "checkedAt": datetime.now(timezone.utc).isoformat()}


def set_ports(endpoints, state):
    isolated = set(state["nodes"])
    down_ports = set(state["manualPorts"]) | {LINKS[link][0] for link in state["links"]}
    errors = []
    for endpoint in endpoints:
        name, port = endpoint.split(":")
        desired = "down" if name in isolated or endpoint in down_ports else "up"
        try:
            result = run("docker", "exec", container(name), "ip", "link", "set", "dev", port, desired)
            if result.returncode:
                errors.append(endpoint + " · " + result.stderr.strip())
        except subprocess.TimeoutExpired:
            errors.append(endpoint + " · команда не ответила вовремя")
    if errors:
        raise RuntimeError("\n".join(errors))
    return {"ok": True}


def run_required(command, message, *, timeout=8):
    result = run(*command, timeout=timeout)
    if result.returncode:
        details = (result.stderr.strip() or result.stdout.strip())[-700:]
        raise RuntimeError(message + (" " + details if details else ""))
    return result.stdout


def restore_topology(states):
    missing = [name for name in NODES if container(name) not in states]
    if missing:
        raise RuntimeError("В стенде отсутствуют контейнеры " + ", ".join(missing) + ".")
    stopped = [container(name) for name in NODES if states[container(name)][0] != "running"]
    if stopped:
        run_required(("docker", "start", *stopped), "Не удалось запустить контейнеры стенда.", timeout=20)

    interfaces = {}
    for name in NODES:
        ports = inspect_ports(name)
        if name + ":lo" not in ports:
            raise RuntimeError("Не удалось прочитать интерфейсы узла " + name + ".")
        interfaces.update(ports)

    missing_links = []
    for first, second in LINKS.values():
        if first not in interfaces and second not in interfaces:
            missing_links.append((first, second))
            continue
        a, b = interfaces.get(first), interfaces.get(second)
        if not a or not b or (a[1], a[2]) != (b[2], b[1]):
            raise RuntimeError(f"Проверь пару {first} и {second}. Один из портов занят другой связью.")

    for first, second in missing_links:
        run_required(("containerlab", "tools", "veth", "create", "-a", container(first), "-b", container(second)),
                     f"Не удалось восстановить связь {first} — {second}.")

    for name, (address, network, gateway) in HOST_ENDPOINTS.items():
        prefix = ("docker", "exec", container(name), "ip")
        if not ipv4_addresses(name).get(name + ":eth1"):
            run_required((*prefix, "addr", "replace", address, "dev", "eth1"),
                         f"Не удалось назначить адрес узлу {name}.")
        route = run_required((*prefix, "-4", "route", "show", "exact", network),
                             f"Не удалось прочитать маршрут на узле {name}.")
        if not route.strip():
            run_required((*prefix, "route", "replace", network, "via", gateway, "dev", "eth1"),
                         f"Не удалось настроить маршрут на узле {name}.")


def change(kind, name=None, desired=None):
    STATE_DIR.mkdir(mode=0o755, exist_ok=True)
    with (STATE_DIR / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        states = node_state()
        if kind == "restore":
            restore_topology(states)
        state = experiment_state(states)
        all_ports = [port for endpoints in LINKS.values() for port in endpoints]
        manual = set(state["manualPorts"])
        if kind == "restore":
            state.update(links=[], nodes=[])
            manual.clear()
            endpoints = all_ports
        else:
            values = set(state[kind])
            already_disabled = name in values
            if desired == "down":
                values.add(name)
            else:
                values.discard(name)
            state[kind] = sorted(values)
            if kind == "links":
                endpoints = LINKS[name] if desired == "up" else LINKS[name][:1]
                if desired == "up":
                    manual.difference_update(endpoints)
            else:
                endpoints = [port for port in all_ports if port.startswith(name + ":")]
                if desired == "down" and not already_disabled:
                    observed = inspect_ports(name)
                    if not all(port in observed for port in endpoints):
                        raise RuntimeError("Не удалось прочитать порты узла " + name + ".")
                    requested_off = {LINKS[link][0] for link in state["links"]}
                    manual.difference_update(endpoints)
                    manual.update(port for port in endpoints if port not in requested_off and "UP" not in observed[port][0])
        state["manualPorts"] = sorted(manual)

        # Record the requested state so a partial operation can be retried.
        temporary = STATE_FILE.with_suffix(".tmp")
        temporary.write_text(json.dumps(state))
        temporary.replace(STATE_FILE)
        return set_ports(endpoints, state)


def start():
    states = node_state()
    present = [states[container(name)][0] for name in NODES if container(name) in states]
    if len(present) == len(NODES) and all(state == "running" for state in present):
        return {"ok": True}
    if present:
        raise RuntimeError("Некоторые контейнеры остановлены или отсутствуют. Проверь состояние стенда в Linux.")
    user = os.environ.get("SUDO_USER")
    home = Path(pwd.getpwnam(user).pw_dir) if user else Path.home()
    topology = home / "NetSwarm/lab/netswarm.clab.yml"
    deployment = run("containerlab", "deploy", "-t", str(topology), timeout=100)
    if deployment.returncode:
        raise RuntimeError(deployment.stderr.strip()[-1000:] or "Containerlab не запустил стенд.")
    return {"ok": True}


def main(args):
    if args in ([], ["snapshot"]):
        return snapshot()
    if args == ["start"]:
        return start()
    if args == ["restore"]:
        return change("restore")
    targets = {"link": ("links", LINKS), "isolate": ("nodes", NODES)}
    if len(args) == 3 and args[0] in targets and args[2] in ("up", "down"):
        kind, allowed = targets[args[0]]
        if args[1] in allowed:
            return change(kind, args[1], args[2])
    raise ValueError("Неизвестная команда стенда.")


if __name__ == "__main__":
    try:
        response = main(sys.argv[1:])
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        response = {"error": str(error)}
    print(json.dumps(response, ensure_ascii=False))
