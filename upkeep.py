"""Run the NetSwarm endpoint monitor and keep a local health record."""

import argparse
from collections import deque
from contextlib import contextmanager
import errno
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import plistlib
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

from agents import analyze
import netwire
from peer_exchange import AgentExchange
from probe import check as check_http, positive, summarize_samples
import windows_tasks

if os.name == "nt":
    import msvcrt
else:
    import fcntl


HERE = Path(__file__).resolve().parent
LABEL = "ru.netswarm.upkeep"
HEARTBEAT_INTERVAL = 2
HEARTBEAT_TTL = 15
PROBE_DEADLINE = 4
STATUS = "status.json"
FAILURES_TO_RESTART = 3
MAX_RESTARTS = 3
RESTART_COOLDOWN = 30
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def state_directory():
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local")
        return base / "NetSwarm/Upkeep"
    if sys.platform == "darwin":
        return Path.home() / "Library/Application Support/NetSwarm/Upkeep"
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "netswarm/upkeep"


def atomic_write(path, contents):
    stream = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(contents)
        for attempt in range(5):
            try:
                temporary.replace(path)
                break
            except PermissionError:
                if sys.platform != "win32" or attempt == 4:
                    raise
                time.sleep(0.05)
    finally:
        temporary.unlink(missing_ok=True)


def write_json(path, contents):
    atomic_write(path, json.dumps(contents, ensure_ascii=False, allow_nan=False) + "\n")


@contextmanager
def exclusive(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (directory / "agent.lock").open("a+b") as lock:
        try:
            if os.name == "nt":
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            if error.errno not in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
                raise
            raise ValueError("Агент уже запущен с этой папкой состояния.") from error
        try:
            yield
        finally:
            if os.name == "nt":
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def notify_systemd(message):
    address = os.environ.get("NOTIFY_SOCKET") if sys.platform == "linux" else None
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
            channel.setblocking(False)
            channel.sendto(message.encode(), "\0" + address[1:] if address.startswith("@") else address)


def read_status(path):
    with path.open(encoding="utf-8") as stream:
        data = json.load(stream)
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise ValueError("Файл состояния агента имеет неподдерживаемый формат.")
    return data


def endpoint_python():
    executable = Path(sys.executable)
    if sys.platform == "win32" and executable.name.lower() == "pythonw.exe":
        executable = executable.with_name("python.exe")
    return str(executable)


def probe(target, port):
    command = [endpoint_python(), "-X", "utf8", "-B", str(HERE / "probe.py"), "watch", "--target", target,
               "--port", str(port), "--timeout", "2", "--count", "1", "--require-success"]
    try:
        result = subprocess.run(command, capture_output=True, encoding="utf-8", timeout=PROBE_DEADLINE,
                                creationflags=CREATE_NO_WINDOW)
        if result.returncode not in (0, 1) or not result.stdout:
            raise ValueError("Процесс HTTP-пробы завершился без измерения.")
        sample = json.loads(result.stdout)
        return {"ok": sample["ok"], "error": sample["error"], "elapsed_ms": sample["elapsed_ms"], "measured": True}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "Процесс HTTP-пробы превысил тайм-аут.", "elapsed_ms": None, "measured": False}
    except (OSError, ValueError, KeyError) as error:
        return {"ok": False, "error": str(error), "elapsed_ms": None, "measured": False}


class ModelJob:
    def __init__(self, args, samples):
        source = args.state_dir / "analysis-input.jsonl"
        atomic_write(source, "".join(json.dumps(sample) + "\n" for sample in samples))
        self.output = tempfile.TemporaryFile(mode="w+b", dir=args.state_dir)
        self.deadline = time.monotonic() + args.deadline
        try:
            self.process = subprocess.Popen(
                [endpoint_python(), "-X", "utf8", "-B", str(HERE / "agents.py"), str(source), "--mode", args.mode,
                 "--model", args.model, "--port", str(args.model_port)],
                stdin=subprocess.DEVNULL, stdout=self.output, stderr=subprocess.STDOUT,
                creationflags=CREATE_NO_WINDOW,
            )
        except BaseException:
            self.output.close()
            raise

    def result(self):
        code = self.process.poll()
        if code is None:
            if time.monotonic() < self.deadline:
                return None
            raise ValueError("Локальная модель не завершила анализ до истечения тайм-аута.")
        self.output.seek(0)
        contents = self.output.read(65536).decode("utf-8", errors="replace")
        if code != 0:
            raise ValueError(contents.strip()[-300:] or f"Процесс анализа завершился с кодом {code}.")
        return json.loads(contents)

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        self.output.close()


class Monitor:
    def __init__(self, args):
        self.args = args
        self.path = args.state_dir / STATUS
        try:
            prior = read_status(self.path)
        except (FileNotFoundError, ValueError, UnicodeError):
            prior = {}
        starts = prior.get("starts", 0)
        self.state = {"schema": 1, "device": socket.gethostname(), "pid": os.getpid(),
                      "starts": (starts if type(starts) is int and starts >= 0 else 0) + 1,
                      "lifecycle": "running", "started_at": time.time(), "heartbeat_ttl_s": HEARTBEAT_TTL,
                      "target": f"{args.target}:{args.port}", "probe": None,
                      "requested_mode": args.mode, "effective_mode": None, "analysis": None,
                      "model_error": None, "analyzing": False}
        recover = args.restart_user_unit or args.restart_windows_demo
        self.recovery = Recovery(args, self.state["target"], prior, self.event) if recover else None
        if self.recovery is not None:
            self.state["recovery"] = self.recovery.status
        self.samples = deque(maxlen=20)
        self.sample_number = 0
        self.job = None
        self.stopping = False
        self.next_model = 0
        self.retry_at = 0
        self.log = RotatingFileHandler(args.state_dir / "events.jsonl", maxBytes=256 * 1024,
                                       backupCount=2, encoding="utf-8")
        self.exchange = None
        if args.wire_profile is not None:
            try:
                profile = netwire.Profile.load(args.wire_profile, "agent")
                self.exchange = AgentExchange(profile, args.state_dir, probe, self.event)
            except (OSError, ValueError, sqlite3.Error) as error:
                self.state["exchange"] = {"status": "profile_error", "error": str(error)}
                self.event("exchange_profile_error", error=str(error))

    def event(self, event, **details):
        message = json.dumps({"time": time.time(), "event": event, "pid": os.getpid(), **details}, ensure_ascii=False)
        self.log.handle(logging.LogRecord("upkeep", logging.INFO, __file__, 0, message, (), None))
        if self.exchange is not None:
            self.exchange.record(event, details)

    def heartbeat(self):
        self.state["heartbeat_at"] = time.time()
        if self.exchange is not None:
            self.state["exchange"] = self.exchange.connection
            try:
                self.exchange.update(self.state)
            except netwire.WireError as error:
                self.state["exchange"] = {"status": "profile_error", "error": str(error)}
                self.event("exchange_profile_error", error=str(error))
        write_json(self.path, self.state)

    def report(self, report):
        previous = self.state["effective_mode"]
        now = time.time()
        write_json(self.args.state_dir / "analysis.json", {"analyzed_at": now, **report})
        mode = report["mode"]
        self.state["effective_mode"] = mode
        self.state["analysis"] = {"time": now, "verdict": report["verdict"], "conclusion": report["conclusion"]}
        if previous != mode:
            self.event("analysis_mode", mode=mode)

    def rules(self):
        self.report(analyze("rules", {"http": summarize_samples(self.samples), "routes": {}}))

    def sample(self):
        previous = self.state["probe"]
        result = probe(self.args.target, self.args.port)
        if self.stopping:
            return
        self.state["probe"] = {**result, "time": time.time()}
        if previous is None or (previous["ok"], previous["measured"]) != (result["ok"], result["measured"]):
            self.event("probe_health", **result)
            self.next_model = 0
        if self.recovery is not None:
            self.recovery.update(result, self.heartbeat)
        if result["measured"]:
            self.sample_number += 1
            self.samples.append({**result, "sample": self.sample_number, "target": self.state["target"],
                                 "monotonic_s": time.monotonic()})
            if self.state["effective_mode"] in (None, "rules"):
                self.rules()

    def update_model(self):
        if self.job is not None:
            try:
                report = self.job.result()
                if report is None:
                    return
                self.report(report)
                self.state["model_error"] = None
            except (OSError, ValueError) as error:
                self.model_failure(error)
            self.job.close()
            self.job = None
            self.state["analyzing"] = False
            return
        now = time.monotonic()
        if now >= max(self.next_model, self.retry_at):
            self.next_model = now + self.args.retry
            try:
                self.job = ModelJob(self.args, self.samples)
                self.state["analyzing"] = True
            except OSError as error:
                self.model_failure(error)

    def model_failure(self, error):
        self.state["model_error"] = str(error)
        self.retry_at = time.monotonic() + self.args.retry
        self.event("model_failure", error=str(error), retry_s=self.args.retry)
        self.rules()

    def stop(self, *_):
        self.stopping = True

    def run(self):
        next_probe, next_heartbeat = 0, 0
        try:
            self.event("started", target=self.state["target"], mode=self.args.mode)
            self.heartbeat()
            if self.exchange is not None:
                self.exchange.start()
            notify_systemd("READY=1")
            while not self.stopping:
                now = time.monotonic()
                if now >= next_probe:
                    self.sample()
                    next_probe = time.monotonic() + self.args.interval
                if self.stopping:
                    break
                if self.args.mode != "rules" and self.samples:
                    self.update_model()
                if now >= next_heartbeat:
                    self.heartbeat()
                    notify_systemd("WATCHDOG=1")
                    next_heartbeat = time.monotonic() + HEARTBEAT_INTERVAL
                time.sleep(0.25)
        finally:
            if self.job is not None:
                self.job.close()
            if self.stopping:
                self.state.update(lifecycle="stopped", analyzing=False)
                self.heartbeat()
                self.event("stopped")
            if self.exchange is not None:
                self.exchange.close()
            self.log.close()


class Recovery:
    def __init__(self, args, target, prior, event):
        self.windows_demo = args.restart_user_unit is None
        self.unit = windows_tasks.DEMO_TASK if self.windows_demo else args.restart_user_unit
        self.pause = args.state_dir / "recovery.paused"
        self.event = event
        saved = prior.get("recovery")
        if not isinstance(saved, dict) or saved.get("unit") != self.unit or prior.get("target") != target:
            saved = {}
        attempts = saved.get("attempts")
        last_action = saved.get("attempted_at")
        attempts = attempts if type(attempts) is int and 0 <= attempts <= MAX_RESTARTS else 0
        last_action = last_action if type(last_action) in (int, float) and last_action > 0 else None
        remaining = min(RESTART_COOLDOWN, max(0, RESTART_COOLDOWN - (time.time() - last_action))) if last_action else 0
        self.next_attempt = time.monotonic() + remaining
        self.status = {"unit": self.unit, "state": "monitoring", "failures": 0, "attempts": attempts,
                       "attempted_at": last_action, "accepted": saved.get("accepted") is True and attempts > 0,
                       "confirmed_at": None, "error": None}

    def update(self, probe_result, persist):
        if not probe_result["measured"]:
            self.status.update(state="measurement_unavailable", failures=0)
            return
        if probe_result["ok"]:
            if self.status["attempts"]:
                accepted = self.status["accepted"]
                self.status.update(state="recovered" if accepted else "restored", confirmed_at=time.time(), error=None)
                self.event("recovery_confirmed" if accepted else "service_restored", unit=self.unit,
                           attempt=self.status["attempts"])
            self.status.update(failures=0, attempts=0, accepted=False)
            if self.status["state"] not in ("recovered", "restored"):
                self.status.update(state="monitoring", error=None)
            return
        self.status["failures"] += 1
        if self.pause.exists():
            self.status.update(state="paused", failures=0)
        elif self.status["failures"] < FAILURES_TO_RESTART:
            self.status["state"] = "detecting"
        elif self.status["attempts"] >= MAX_RESTARTS:
            self.status["state"] = "verifying" if time.monotonic() < self.next_attempt else "exhausted"
        elif time.monotonic() < self.next_attempt:
            self.status["state"] = "cooldown"
        else:
            self.restart(persist)

    def restart(self, persist):
        self.next_attempt = time.monotonic() + RESTART_COOLDOWN
        self.status.update(state="requesting", attempts=self.status["attempts"] + 1,
                           attempted_at=time.time(), confirmed_at=None, error=None)
        persist()
        self.event("restart_requested", unit=self.unit, attempt=self.status["attempts"])
        try:
            if self.windows_demo:
                windows_tasks.run(windows_tasks.RESTART, timeout=9)
            else:
                subprocess.run(
                    ["systemctl", "--user", "--no-ask-password", "--no-block", "--job-mode=fail", "restart", self.unit],
                    capture_output=True, text=True, check=True, timeout=3,
                )
            self.status.update(state="verifying", accepted=True)
            self.event("restart_accepted", unit=self.unit)
        except (OSError, subprocess.SubprocessError) as error:
            detail = getattr(error, "stderr", None) or str(error)
            self.status.update(state="restart_failed", error=str(detail).strip()[-300:])
            self.event("restart_failed", unit=self.unit, error=self.status["error"])
        persist()


def service_file(args):
    command = [sys.executable, "-B", str(HERE / "upkeep.py"), "run", "--state-dir", str(args.state_dir),
               "--target", args.target, "--port", str(args.port), "--interval", str(args.interval), "--mode", args.mode,
               "--model", args.model, "--model-port", str(args.model_port), "--deadline", str(args.deadline),
               "--retry", str(args.retry)]
    if args.restart_user_unit:
        command.extend(["--restart-user-unit", args.restart_user_unit])
    if args.wire_profile is not None:
        command.extend(["--wire-profile", str(args.wire_profile)])
    if sys.platform == "darwin":
        return plistlib.dumps({"Label": LABEL, "ProgramArguments": command, "RunAtLoad": True,
                               "KeepAlive": {"SuccessfulExit": False}, "ThrottleInterval": 10,
                               "ProcessType": "Background", "Umask": 0o077}).decode()
    quoted = " ".join(json.dumps(value.replace("%", "%%").replace("$", "$$"), ensure_ascii=False) for value in command)
    return f"""[Unit]
Description=NetSwarm endpoint upkeep
StartLimitIntervalSec=120
StartLimitBurst=5

[Service]
Type=notify
ExecStart={quoted}
Restart=on-failure
RestartSec=5s
WatchdogSec=20s
TimeoutStopSec=8s
NoNewPrivileges=yes
UMask=0077

[Install]
WantedBy=default.target
"""


def windows_command(args):
    if sys.platform != "win32":
        raise ValueError("Эта команда предназначена для Windows.")
    if args.command == "windows-remove":
        windows_tasks.run(windows_tasks.REMOVE)
        print("Тестовые задачи NetSwarm удалены. Журналы сохранены.")
        return
    if args.command == "windows-demo-stop":
        windows_tasks.run(windows_tasks.STOP)
        print("Тестовая служба остановлена. Проверь, как работает восстановление.")
        return
    started = time.time()
    analysis = ["--mode", args.mode, "--model", args.model, "--model-port", str(args.model_port)]
    if args.wire_profile is not None:
        analysis.extend(["--wire-profile", str(args.wire_profile)])
    windows_tasks.install(HERE, args.state_dir, "0.0.0.0" if args.lan else "127.0.0.1", args.port, analysis)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            snapshot = read_status(args.state_dir / STATUS)
            if (snapshot["started_at"] >= started and snapshot["lifecycle"] == "running"
                    and snapshot["target"] == f"127.0.0.1:{args.port}"
                    and (snapshot["probe"] or {}).get("ok") and check_http("127.0.0.1", args.port, 1)["ok"]):
                print(f"Агент запущен, HTTP-сервис отвечает на порту {args.port}.\n{args.state_dir / STATUS}")
                return
        except FileNotFoundError:
            pass
        time.sleep(0.5)
    raise ValueError("Задачи зарегистрированы, но пока нет подтверждённого ответа. Проверь Планировщик заданий и команду status.")


def model_options(parser):
    parser.add_argument("--mode", choices=("rules", "single", "team"), default="rules")
    parser.add_argument("--model", default="netswarm-local")
    parser.add_argument("--model-port", type=int, default=11435)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "service-file", "status"):
        command = commands.add_parser(name)
        command.add_argument("--state-dir", type=Path, default=state_directory())
        if name != "status":
            command.add_argument("--target", type=ipaddress.IPv4Address, default="127.0.0.1")
            command.add_argument("--port", type=int, default=8080)
            model_options(command)
            command.add_argument("--interval", type=positive, default=5)
            command.add_argument("--deadline", type=positive, default=35)
            command.add_argument("--retry", type=positive, default=60)
            command.add_argument("--wire-profile", type=Path, help="Профиль агента NetSwarm для обмена по сети.")
            recovery = command.add_mutually_exclusive_group()
            recovery.add_argument("--restart-user-unit", help="Имя одной пользовательской службы systemd на этом устройстве.")
            recovery.add_argument("--restart-windows-demo", action="store_true", help="Восстанавливать локальный тестовый сервис NetSwarm в Windows.")
    install = commands.add_parser("windows-install", help="Установить и запустить тестовый агент и HTTP-службу в Windows.")
    install.add_argument("--state-dir", type=Path, default=state_directory())
    install.add_argument("--port", type=int, default=18080)
    install.add_argument("--lan", action="store_true", help="Разрешить тестовому HTTP-сервису принимать подключения по сети.")
    install.add_argument("--wire-profile", type=Path, help="Профиль агента NetSwarm для обмена по сети.")
    model_options(install)
    commands.add_parser("windows-demo-stop", help="Остановить тестовый сервис для проверки восстановления.")
    commands.add_parser("windows-remove", help="Удалить две тестовые задачи Windows и сохранить журналы.")
    args = parser.parse_args()
    if hasattr(args, "state_dir"):
        args.state_dir = args.state_dir.expanduser().resolve()
    if getattr(args, "wire_profile", None) is not None:
        args.wire_profile = args.wire_profile.expanduser().resolve()
    if hasattr(args, "port") and not 1 <= args.port <= 65535:
        parser.error("Порт должен быть в диапазоне 1–65535.")
    if hasattr(args, "model_port") and not 1 <= args.model_port <= 65535:
        parser.error("Порт модели должен быть в диапазоне 1–65535.")
    if args.command in ("run", "service-file"):
        args.target = str(args.target)
        if args.restart_windows_demo and (sys.platform != "win32" or args.target != "127.0.0.1"):
            parser.error("Восстановление тестового сервиса Windows поддерживается только по адресу 127.0.0.1 на Windows.")
        if args.restart_user_unit and (
            sys.platform != "linux" or not shutil.which("systemctl") or args.target != "127.0.0.1"
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,119}\.service", args.restart_user_unit)
            or args.restart_user_unit == "netswarm-upkeep.service"
        ):
            parser.error("Для восстановления укажи отдельную службу systemd и адрес 127.0.0.1 на Linux.")
    try:
        if args.command in ("windows-install", "service-file") and args.wire_profile is not None:
            netwire.Client(netwire.Profile.load(args.wire_profile, "agent"))
        if args.command.startswith("windows-"):
            windows_command(args)
        elif args.command == "service-file":
            if sys.platform not in ("darwin", "linux"):
                raise ValueError("Поддерживаются службы macOS и Linux с systemd.")
            print(service_file(args), end="")
        elif args.command == "status":
            data = read_status(args.state_dir / STATUS)
            if data["lifecycle"] == "running":
                age = time.time() - data["heartbeat_at"]
                if not -5 <= age <= data["heartbeat_ttl_s"]:
                    data["lifecycle"] = "stale"
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            with exclusive(args.state_dir):
                monitor = Monitor(args)
                signal.signal(signal.SIGINT, monitor.stop)
                signal.signal(signal.SIGTERM, monitor.stop)
                monitor.run()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        detail = getattr(error, "stderr", None) or str(error)
        print(f"NetSwarm: {str(detail).strip()[-1000:]}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
