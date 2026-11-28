"""Deploy the isolated two-PC lab and coordinate controlled service outages."""

import argparse
import fcntl
import json
from pathlib import Path
import subprocess
import sys
import time
from uuid import uuid4


HERE = Path(__file__).resolve().parent
BRIDGE = "br-nsagents"
ADDRESSES = {"pc-a": "10.88.1.2", "pc-b": "10.88.2.2"}
NODES = ("pc-a", "r-a", "r-b", "pc-b")


def command(*arguments):
    return subprocess.run(arguments, check=True, text=True, capture_output=True).stdout


def container(node):
    return "clab-nsagents-" + node


def execute(node, *arguments):
    return command("docker", "exec", container(node), *arguments)


def deploy():
    running = set(command("docker", "ps", "--format", "{{.Names}}").splitlines())
    expected = {container(node) for node in NODES}
    if expected <= running:
        return
    if expected & running:
        raise ValueError("Стенд развёрнут частично. Проверь состояние контейнеров nsagents.")
    if not Path("/sys/class/net", BRIDGE, "bridge").exists():
        command("ip", "link", "add", BRIDGE, "type", "bridge")
    command("ip", "link", "set", BRIDGE, "up")
    subprocess.run(["containerlab", "deploy", "-t", str(HERE / "topology.clab.yml")],
                   check=True, stdout=sys.stderr)


def take_status():
    routes = {}
    for node, peer in [("pc-a", "pc-b"), ("pc-b", "pc-a")]:
        routes[node] = execute(node, "ip", "-4", "route", "get", ADDRESSES[peer]).strip()
    ports = json.loads(command("ip", "-j", "link", "show", "master", BRIDGE))
    return {"routes": routes, "switch_ports": sorted(port["ifname"] for port in ports)}


def probe_peer(node, peer):
    data = execute(node, "python", "-B", "/app/probe.py", "watch", "--target", ADDRESSES[peer],
                   "--count", "1", "--require-success")
    return json.loads(data)


def ready():
    for _ in range(20):
        try:
            baseline = {"pc-a": probe_peer("pc-a", "pc-b"), "pc-b": probe_peer("pc-b", "pc-a")}
            return baseline
        except subprocess.CalledProcessError:
            time.sleep(0.5)
    raise ValueError("HTTP между двумя ПК ещё недоступен.")


def trigger(node, trial, port, stimulus):
    execute(node, "python", "-B", "/app/endpoint.py", "trigger", trial, str(port), stimulus)


def events(node, trial):
    rows = [json.loads(line) for line in command("docker", "logs", "--tail", "100", container(node)).splitlines()]
    return [event for event in rows if event["trial"] == trial]


def wait_stage(node, trial, stage):
    deadline = time.monotonic() + 80
    while time.monotonic() < deadline:
        rows = events(node, trial)
        if any(row["stage"] == stage for row in rows):
            return rows
        time.sleep(0.4)
    raise ValueError(f"{node} не зарегистрировал этап {stage}.")


def run(port):
    baseline = ready()
    topology = take_status()
    if topology["switch_ports"] != ["nsag-a", "nsag-b"]:
        raise ValueError("На коммутаторе стенда не подтверждены обе линии.")
    trials = []
    for own, peer in [("pc-a", "pc-b"), ("pc-b", "pc-a")]:
        trial = str(uuid4())
        trigger(own, trial, port, "own-outage")
        wait_stage(own, trial, "stimulus")
        trigger(peer, trial, port, "observe")
        wait_stage(peer, trial, "observation")
        execute(own, "python", "-B", "/app/endpoint.py", "observed", trial)
        timeline = wait_stage(own, trial, "done") + wait_stage(peer, trial, "done")
        trials.append({"affected": own, "events": sorted(timeline, key=lambda row: row["monotonic_s"])})
    return {"lab": "nsagents", "topology": topology, "baseline": baseline, "trials": trials,
            "final": {"pc-a": probe_peer("pc-a", "pc-b"), "pc-b": probe_peer("pc-b", "pc-a")}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("up", "status", "run"))
    parser.add_argument("--port", type=int)
    args = parser.parse_args()
    if args.action == "run" and (args.port is None or not 1 <= args.port <= 65535):
        parser.error("Для прогона нужен порт локальной модели.")
    try:
        if args.action == "up":
            deploy()
            print(json.dumps({"topology": take_status(), "baseline": ready()}, ensure_ascii=False))
        elif args.action == "status":
            print(json.dumps(take_status(), ensure_ascii=False))
        else:
            with (HERE / ".run.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                print(json.dumps(run(args.port), ensure_ascii=False))
    except (subprocess.CalledProcessError, OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            print(error.stderr.strip(), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
