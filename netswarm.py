"""Run deterministic service-availability experiments on a simulated network."""

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path


PRIMARY = ("r1-r2", "r2-r4")
BACKUP = ("r1-r3", "r3-r4")


@dataclass(frozen=True)
class Scenario:
    name: str
    scheduled_failures: dict


SCENARIOS = (
    Scenario("healthy", {}),
    Scenario("primary_link_down", {2: ("r1-r2",)}),
    Scenario("both_routes_down", {2: ("r1-r2", "r1-r3")}),
)


@dataclass
class Network:
    failed_links: set = field(default_factory=set)
    route: tuple = PRIMARY

    def route_available(self, route):
        return self.failed_links.isdisjoint(route)

    def probe(self):
        return self.route_available(self.route)

    def select_backup(self):
        if not self.route_available(BACKUP):
            return False
        self.route = BACKUP
        return True


def run(scenario, policy, samples=6):
    network = Network()
    trace = []
    detected_step = None
    fault_step = None
    recovery_step = None
    attempts = 0
    unavailable = 0

    def record(step, event, **details):
        trace.append({"scenario": scenario.name, "policy": policy,
                      "step": step, "event": event, **details})

    for step in range(samples):
        failures = scenario.scheduled_failures.get(step, ())
        if failures:
            network.failed_links.update(failures)
            if fault_step is None:
                fault_step = step
            record(step, "link_failure", links=failures)

        # The client probe measures service availability separately from the action.
        available = network.probe()
        record(step, "probe", available=available, route=network.route)
        if available:
            if detected_step is not None and recovery_step is None:
                recovery_step = step
            continue

        unavailable += 1
        if detected_step is None:
            detected_step = step
            record(step, "incident_detected", failed_links=sorted(network.failed_links))
            if policy == "failover":
                attempts += 1
                applied = network.select_backup()
                record(step, "failover", applied=applied, route=network.route,
                       reason="backup_available" if applied else "backup_unavailable")

    summary = {
        "scenario": scenario.name,
        "policy": policy,
        "available_samples": samples - unavailable,
        "total_samples": samples,
        "detection_steps": None if detected_step is None else detected_step - fault_step,
        "recovery_steps": None if recovery_step is None else recovery_step - detected_step,
        "failover_attempts": attempts,
    }
    return summary, trace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace", type=Path, help="Write the event log as JSON Lines.")
    args = parser.parse_args()

    events = []
    for scenario in SCENARIOS:
        for policy in ("monitor", "failover"):
            summary, trace = run(scenario, policy)
            print(json.dumps(summary))
            events.extend(trace)

    if args.trace:
        with args.trace.open("w", encoding="utf-8") as output:
            for event in events:
                output.write(json.dumps(event) + "\n")


if __name__ == "__main__":
    main()
