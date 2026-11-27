"""Serve the NetSwarm dashboard and read the lab without changing its state."""

import argparse
import json
import subprocess
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DIRECTORY = Path(__file__).resolve().parent
WORKSPACE = DIRECTORY.parents[2]

SNAPSHOT = DIRECTORY / "lab_bridge.py"


class LiveSnapshot:
    def __init__(self):
        self.lock = threading.Lock()
        self.sample = None
        self.next_read = 0.0

    def read(self):
        with self.lock:
            if time.monotonic() >= self.next_read:
                self.sample = self.collect()
                self.next_read = time.monotonic() + 1.0
            return self.sample

    @staticmethod
    def collect():
        lima = WORKSPACE / "work/lima-bin/bin/limactl"
        vm = WORKSPACE / "work/lm/netswarm/lima.yaml"

        if lima.is_file() and vm.is_file():
            import os
            environment = dict(os.environ, LIMA_HOME=str(vm.parents[1]))
            command = [str(lima), "shell", "--workdir", "/tmp", "netswarm", "sudo", "python3", "-"]
        else:
            environment = None
            command = ["python3", "-"]

        try:
            process = subprocess.run(
                command, input=SNAPSHOT.read_text(), capture_output=True, text=True,
                timeout=14, env=environment,
            )
            if process.returncode:
                return {"error": (process.stderr.strip() or "Стенд не ответил")[-320:]}
            return json.loads(process.stdout)
        except (OSError, subprocess.TimeoutExpired, ValueError) as error:
            return {"error": str(error)}


class DashboardHandler(BaseHTTPRequestHandler):
    snapshot = LiveSnapshot()

    def do_GET(self):
        if self.path == "/":
            self.respond((DIRECTORY / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif self.path == "/api/live":
            result = self.snapshot.read()
            self.respond(json.dumps(result, ensure_ascii=False).encode(), "application/json; charset=utf-8")
        else:
            self.send_error(404)

    def respond(self, body, content_type):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open", action="store_true", help="Open the dashboard in the default browser.")
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), DashboardHandler) as server:
        address = "http://127.0.0.1:{}/".format(server.server_port)
        print(f"NetSwarm dashboard: {address}", flush=True)
        if args.open:
            webbrowser.open(address)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
