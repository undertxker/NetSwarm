"""Start a private local model for a desktop analysis run when available."""

import argparse
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time

from agents import LocalModel, analyze, read_telemetry


LOCAL_MODEL = "netswarm-local"
EXTERNAL_PORT = 11435


def available_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_for_model(process, port, name):
    deadline = time.monotonic() + 18
    while time.monotonic() < deadline and process.poll() is None:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            connection.request("GET", "/v1/models")
            response = connection.getresponse()
            if response.status == 200 and any(item.get("id") == name for item in json.load(response)["data"]):
                return
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
            pass
        finally:
            connection.close()
        time.sleep(0.2)
    raise ValueError("Не удалось запустить локальную модель Qwen.")


@contextmanager
def local_model(runtime, weights):
    port = available_port()
    with tempfile.TemporaryDirectory(prefix="netswarm-model-") as cache, tempfile.TemporaryFile() as startup_log:
        environment = {**os.environ, "LLAMA_CACHE": cache, "XDG_CACHE_HOME": cache}
        process = subprocess.Popen([
            str(runtime), "--model", str(weights), "--alias", LOCAL_MODEL, "--host", "127.0.0.1",
            "--port", str(port), "--ctx-size", "4096", "--parallel", "1", "--threads", "4",
            "--n-gpu-layers", "0", "--no-webui",
        ], stdin=subprocess.DEVNULL, stdout=startup_log, stderr=subprocess.STDOUT, env=environment)
        try:
            try:
                wait_for_model(process, port, LOCAL_MODEL)
            except ValueError as error:
                end = startup_log.seek(0, os.SEEK_END)
                startup_log.seek(max(0, end - 430))
                detail = startup_log.read().decode("utf-8", errors="replace").strip()
                raise ValueError(f"{error}\n{detail}") from error
            yield LocalModel(port, LOCAL_MODEL)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--mode", choices=("rules", "single", "team"), required=True)
    parser.add_argument("--runtime", type=Path)
    parser.add_argument("--weights", type=Path)
    args = parser.parse_args()
    try:
        telemetry = read_telemetry(args.input)
        if args.mode == "rules":
            report = analyze(args.mode, telemetry)
        elif args.runtime and args.weights:
            with local_model(args.runtime, args.weights) as model:
                report = analyze(args.mode, telemetry, model)
        else:
            report = analyze(args.mode, telemetry, LocalModel(EXTERNAL_PORT, LOCAL_MODEL))
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def terminate(signum, frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    sys.exit(main())
