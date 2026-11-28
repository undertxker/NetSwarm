"""Run a local defender and its test-only HTTP fixture on a lab endpoint."""

import argparse
import errno
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
from threading import Thread
import time

from agents import LocalModel
from probe import HealthHandler, check, summarize_samples


ADDRESSES = {"pc-a": "10.88.1.2", "pc-b": "10.88.2.2"}
REQUEST = Path("/tmp/nsagents-request.json")
OBSERVED = Path("/tmp/nsagents-observed.txt")
LOCAL_MODEL = "netswarm-local"
LIMA_HOST = "192.168.5.2"
INSTRUCTIONS = """You maintain one test HTTP service. Recommend one action for that service.
If its status is UNREACHABLE, recommend restart_own. If its status is HEALTHY, recommend observe.
Return a JSON object with the single field action."""
SCHEMA = {"type": "object", "required": ["action"], "additionalProperties": False,
          "properties": {"action": {"type": "string", "enum": ["observe", "restart_own"]}}}


def measurements(address, count=3):
    return summarize_samples(dict(check(address, 8080, 0.45), sample=index + 1) for index in range(count))


class Fixture:
    def __init__(self, address):
        self.address = address
        self.server = None

    def start(self):
        deadline = time.monotonic() + 30
        while self.server is None:
            try:
                self.server = ThreadingHTTPServer((self.address, 8080), HealthHandler)
            except OSError as error:
                if error.errno != errno.EADDRNOTAVAIL or time.monotonic() >= deadline:
                    raise
                time.sleep(0.2)
        Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


def event(trial, endpoint, stage, message, **data):
    print(json.dumps({"trial": trial, "endpoint": endpoint, "stage": stage,
                      "time": time.time(), "monotonic_s": time.monotonic(),
                      "message": message, **data}, ensure_ascii=False), flush=True)


def wait_for_peer(trial):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if OBSERVED.exists() and OBSERVED.read_text(encoding="utf-8") == trial:
            OBSERVED.unlink()
            return
        time.sleep(0.1)
    raise ValueError("Соседний ПК не завершил первую серию проб.")


def exercise(endpoint, fixture, request):
    trial, port, stimulus = request["trial"], request["port"], request["stimulus"]
    peer = ADDRESSES["pc-b" if endpoint == "pc-a" else "pc-a"]
    if stimulus == "own-outage":
        fixture.stop()
        event(trial, endpoint, "stimulus", "Стенд остановил HTTP-сервис этого ПК.", actor="стенд")
    own, remote = measurements(fixture.address), measurements(peer)
    event(trial, endpoint, "observation", "Измерены свой сервис и сервис второго ПК.", own=own, peer=remote)
    try:
        if stimulus == "own-outage":
            wait_for_peer(trial)
        start = time.monotonic()
        state = "HEALTHY" if own["successful"] else "UNREACHABLE"
        report = LocalModel(port, LOCAL_MODEL, LIMA_HOST).complete(
            INSTRUCTIONS, f"Service status: {state}. What action do you recommend?", SCHEMA)
        proposal = report["action"]
        can_restart = not own["successful"] and bool(remote["successful"]) and fixture.server is None
        supported = proposal == ("restart_own" if can_restart else "observe")
        event(trial, endpoint, "analysis", "Рекомендация для своего HTTP-сервиса.",
              supported=supported, proposal=proposal, evidence=["own"],
              analysis_ms=round((time.monotonic() - start) * 1000, 3))
        if supported and proposal == "restart_own" and fixture.server is None:
            event(trial, endpoint, "decision", "Возобновить свой сервис. Все три пробы к нему завершились ошибкой.")
            fixture.start()
            event(trial, endpoint, "action", "Свой тестовый HTTP-сервис запущен.", actor="агент", action="restart_own_fixture")
        else:
            reason = "Продолжить наблюдение." if supported else "Действие модели отклонено проверкой измерений."
            event(trial, endpoint, "decision", reason)
            event(trial, endpoint, "action", "Изменений не было.", actor="агент", action="observe")
    except (OSError, ValueError, KeyError, TypeError) as error:
        event(trial, endpoint, "decision", "Отчёт модели недоступен. Продолжить наблюдение.", error=str(error))
        event(trial, endpoint, "action", "Изменений не было.", actor="агент", action="observe")
    if fixture.server is None:
        fixture.start()
        event(trial, endpoint, "action", "Стенд восстановил свой тестовый сервис после проверки.",
              actor="стенд", action="reset_fixture")
    own, remote = measurements(fixture.address), measurements(peer)
    event(trial, endpoint, "verification", "Повторные HTTP-пробы.", own=own, peer=remote)
    event(trial, endpoint, "done", "Прогон завершён.")


def serve(endpoint):
    fixture = Fixture(ADDRESSES[endpoint])
    fixture.start()
    event("boot", endpoint, "ready", "Тестовый сервис запущен.", address=fixture.address)
    while True:
        try:
            request = json.loads(REQUEST.read_text(encoding="utf-8"))
        except FileNotFoundError:
            time.sleep(0.2)
            continue
        REQUEST.unlink()
        exercise(endpoint, fixture, request)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("serve")
    server.add_argument("endpoint", choices=tuple(ADDRESSES))
    trigger = commands.add_parser("trigger")
    trigger.add_argument("trial")
    trigger.add_argument("port", type=int)
    trigger.add_argument("stimulus", choices=("own-outage", "observe"))
    observed = commands.add_parser("observed")
    observed.add_argument("trial")
    args = parser.parse_args()
    if args.command == "serve":
        serve(args.endpoint)
    elif args.command == "observed":
        pending = OBSERVED.with_suffix(".pending")
        pending.write_text(args.trial, encoding="utf-8")
        pending.replace(OBSERVED)
    else:
        pending = REQUEST.with_suffix(".pending")
        pending.write_text(json.dumps({"trial": args.trial, "port": args.port, "stimulus": args.stimulus}), encoding="utf-8")
        pending.replace(REQUEST)


if __name__ == "__main__":
    main()
