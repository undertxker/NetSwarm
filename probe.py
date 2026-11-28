"""Serve a lab health check, monitor it, or summarize its JSON Lines log."""

import argparse
import errno
import http.client
import ipaddress
import json
import math
import sys
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HEALTH_BODY = b"netswarm-ok\n"


class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(HEALTH_BODY)))
        self.end_headers()
        self.wfile.write(HEALTH_BODY)

    def log_message(self, *args):
        pass


def serve(address, port, wait_bind):
    deadline = time.monotonic() + wait_bind
    while True:
        try:
            server = ThreadingHTTPServer((address, port), HealthHandler)
            break
        except OSError as error:
            if error.errno != errno.EADDRNOTAVAIL or time.monotonic() >= deadline:
                raise
            time.sleep(0.25)
    with server:
        print(f"NetSwarm listening on {address}:{port}", flush=True)
        server.serve_forever()


def check(address, port, timeout):
    start = time.monotonic()
    connection = http.client.HTTPConnection(address, port, timeout=timeout)
    error = None
    try:
        connection.request("GET", "/health")
        response = connection.getresponse()
        if response.status != 200:
            error = f"HTTP {response.status}"
        elif response.read(len(HEALTH_BODY) + 1) != HEALTH_BODY:
            error = "unexpected response body"
    except (OSError, http.client.HTTPException) as exc:
        error = f"{type(exc).__name__}: {exc}"
    finally:
        connection.close()
    end = time.monotonic()
    return {
        "utc": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "monotonic_s": end,
        "elapsed_ms": round((end - start) * 1000, 3),
        "ok": error is None,
        "error": error,
    }


def monitor(address, port, interval, timeout, count):
    previous = None
    for number in range(count):
        sample_start = time.monotonic()
        sample = check(address, port, timeout)
        current = sample["ok"]
        sample["target"] = f"{address}:{port}"
        sample["sample"] = number + 1
        if not current and previous is not False:
            sample["transition"] = "unavailable"
        elif current and previous is False:
            sample["transition"] = "restored"
        else:
            sample["transition"] = None
        print(json.dumps(sample, ensure_ascii=False), flush=True)
        previous = current
        if number + 1 < count:
            time.sleep(max(0, interval - (time.monotonic() - sample_start)))


def summarize(path):
    with path.open(encoding="utf-8") as events:
        return summarize_samples(json.loads(line) for line in events)


def summarize_samples(samples):
    total = 0
    successes = 0
    open_incident = None
    intervals = []
    for sample in samples:
        total += 1
        if sample["ok"]:
            successes += 1
            if open_incident is not None:
                intervals.append({
                    "first_failed_sample": open_incident["sample"],
                    "first_restored_sample": sample["sample"],
                    "observed_gap_ms": round(
                        (sample["monotonic_s"] - open_incident["monotonic_s"]) * 1000, 3
                    ),
                })
                open_incident = None
        elif open_incident is None:
            open_incident = sample
    return {
        "samples": total,
        "successful": successes,
        "failed": total - successes,
        "success_fraction": successes / total if total else None,
        "observed_interruptions": intervals,
        "open_interruption": open_incident is not None,
    }


def ipv4(value):
    return str(ipaddress.IPv4Address(value))


def positive(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("expected a finite positive number")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("serve")
    server.add_argument("--bind", type=ipv4, default="127.0.0.1")
    server.add_argument("--port", type=int, default=8080)
    server.add_argument("--wait-bind", type=positive, default=0)
    watch = commands.add_parser("watch")
    watch.add_argument("--target", type=ipv4, default="127.0.0.1")
    watch.add_argument("--port", type=int, default=8080)
    watch.add_argument("--interval", type=positive, default=0.25)
    watch.add_argument("--timeout", type=positive, default=0.4)
    watch.add_argument("--count", type=int, default=40)
    watch.add_argument("--require-success", action="store_true", help="Exit 1 on failure with --count 1.")
    summary = commands.add_parser("summary")
    summary.add_argument("path", type=Path)
    args = parser.parse_args()

    if hasattr(args, "port") and not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.command == "serve":
        try:
            serve(args.bind, args.port, args.wait_bind)
        except OSError as exc:
            print(f"Cannot start HTTP service: {exc}", file=sys.stderr)
            return 1
    elif args.command == "watch":
        if args.count < 1 or (args.require_success and args.count != 1):
            parser.error("--count must be positive; --require-success needs --count 1")
        if args.require_success:
            sample = check(args.target, args.port, args.timeout)
            print(json.dumps(sample))
            return 0 if sample["ok"] else 1
        monitor(args.target, args.port, args.interval, args.timeout, args.count)
    else:
        print(json.dumps(summarize(args.path), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
