"""Read Cisco IOS/IOS XE tables and edit one interface description through OpenSSH."""

import argparse
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import time


SSH = "/usr/bin/ssh"
MAX_OUTPUT = 1024 * 1024
PROMPT = re.compile(r"(?:^|\n)([A-Za-z0-9][A-Za-z0-9_.-]{0,95}[>#])[ \t]*$")
MODE_PROMPT = re.compile(r"(?:^|\n)([A-Za-z0-9][A-Za-z0-9_.-]{0,95}(?:\(config(?:-[a-z-]+)?\))?[>#])[ \t]*$")
ESCAPES = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
USERNAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")
MAC = re.compile(r"[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}|[0-9a-f]{2}(?::[0-9a-f]{2}){5}", re.IGNORECASE)
VLAN = re.compile(r"(?:[0-9]{1,4}|all|---)", re.IGNORECASE)
ENTRY_TYPE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,23}")
PORT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_./:-]{0,95}")
TOTAL = re.compile(r"total (?:mac )?addresses(?: for this criterion)?\s*:\s*([0-9]{1,9})", re.IGNORECASE)
COUNTER = re.compile(r"[a-z][a-z ()-]* count\s*:\s*[0-9]+", re.IGNORECASE)
HEADERS = {"vlan mac address type ports": (False, 0),
           "destination address address type vlan destination port": (True, 0),
           "vlan mac address type protocol qos ports": (False, 2),
           "vlan mac address type learn qos ports": (False, 2)}
TITLES = {"mac address table", "static address table", "non-static address table", "unicast entries", "multicast entries"}
COMMANDS = ("show mac address-table", "show mac-address-table")
UNSUPPORTED = re.compile(r"(?im)^\s*%\s*(?:invalid input|ambiguous command|incomplete command|unrecognized command)")
DENIED = re.compile(r"(?im)^\s*%?\s*(?:command authorization failed|authorization failed|access denied|permission denied)")
INTERFACES_COMMAND = "show interfaces description"
INTERFACE_NAME = re.compile(r"[A-Za-z][A-Za-z-]{0,31}[0-9]{1,8}(?:[./:][0-9]{1,8}){0,5}")
INTERFACE_HEADER = re.compile(r"(?:interface|port)\s+status\s+protocol\s+description", re.IGNORECASE)
INTERFACE_ROW = re.compile(
    r"(\S+)[ \t]+(admin(?:istratively)?[ \t]+down|[a-z][a-z-]*)[ \t]+([a-z][a-z-]*)(?:[ \t]+(.*))?",
    re.IGNORECASE | re.ASCII,
)
DESCRIPTION = re.compile(r"[A-Za-z0-9 .,_:()@/+\-]{0,240}")


class CiscoError(ValueError):
    pass


def terminal_text(data):
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    return CONTROLS.sub("", ESCAPES.sub("", text))


def validate_endpoint(host, username, port):
    base, separator, zone = host.partition("%")
    try:
        address = ipaddress.ip_address(base)
        valid_host = not separator or address.version == 6 and re.fullmatch(r"[A-Za-z0-9_]{1,15}", zone) is not None
    except ValueError:
        valid_host = not separator and all(HOST_LABEL.fullmatch(label) for label in host.removesuffix(".").split("."))
    if not valid_host or len(host) > 253 or not USERNAME.fullmatch(username) or not 1 <= port <= 65535:
        raise CiscoError("Укажи адрес, SSH-логин и порт устройства Cisco.")


def login_error(text, device="Cisco"):
    lower = text.lower()
    if "remote host identification has changed" in lower:
        return f"SSH-ключ устройства {device} изменился. Сверь его отпечаток с данными стенда."
    if "host key verification failed" in lower or "no host key is known" in lower:
        return f"SSH-ключ устройства {device} неизвестен. Сверь отпечаток и добавь ключ через «Открыть SSH»."
    if "permission denied" in lower or "too many authentication failures" in lower:
        return "SSH не принял учётную запись. Проверь логин и настройку ключа или ssh-agent на Mac."
    if "no matching" in lower:
        return "SSH не согласовал алгоритмы с устройством Cisco. Сверь модель, версию IOS и настройки SSH."
    if any(reason in lower for reason in ("connection refused", "connection timed out", "no route to host", "could not resolve")):
        last_line = text.strip().splitlines()[-1]
        return f"Не удалось подключиться к SSH. {last_line[:320]}"
    return f"SSH-сессия завершилась до ответа {device}. Проверь устройство и права учётной записи."


@contextmanager
def ssh_session(host, username, port, config=None, *, session_type=None, bind_address=None):
    options = ["BatchMode=yes", "StrictHostKeyChecking=yes", "ConnectTimeout=6", "ConnectionAttempts=1",
               "ForwardAgent=no", "ClearAllForwardings=yes", "PermitLocalCommand=no", "EscapeChar=none",
               "ControlMaster=no", "ControlPath=none", "RemoteCommand=none"]
    arguments = [SSH, "-tt"]
    if config is not None:
        arguments.extend(["-F", str(config)])
    if bind_address is not None:
        arguments.extend(["-b", str(ipaddress.ip_address(bind_address))])
    for option in options:
        arguments.extend(["-o", option])
    arguments.extend(["-p", str(port), "-l", username, "--", host])
    process = subprocess.Popen(arguments, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               env={**os.environ, "TERM": "dumb", "LC_ALL": "C"})
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            yield (session_type or CiscoSession)(process, selector)
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        with suppress(BrokenPipeError):
            process.stdin.close()
        process.stdout.close()


class CiscoSession:
    device = "Cisco"
    initial_prompt = PROMPT
    prompt_help = "приглашение IOS"

    def __init__(self, process, selector):
        self.process = process
        self.selector = selector
        self.deadline = time.monotonic() + 30
        self.exec_prompt = self.read_prompt(self.initial_prompt, 9).group(1)
        self.prompt = self.exec_prompt

    def read_prompt(self, matcher, timeout):
        deadline = min(self.deadline, time.monotonic() + timeout)
        received = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not self.selector.select(remaining):
                if self.process.poll() is not None:
                    raise CiscoError(login_error(terminal_text(received), self.device))
                raise CiscoError(f"{self.device} не завершил ответ вовремя. Проверь доступность SSH и {self.prompt_help}.")
            chunk = os.read(self.process.stdout.fileno(), 32768)
            if not chunk:
                raise CiscoError(login_error(terminal_text(received), self.device))
            received.extend(chunk)
            if len(received) > MAX_OUTPUT:
                raise CiscoError(f"Вывод {self.device} превышает 1 МиБ. Ответ мог быть неполным.")
            # Only decode the tail while waiting. The earlier bytes can contain thousands of records.
            tail = terminal_text(received[-2048:])
            if re.search(r"(?:^|\n)[ \t]*--More--[ \t]*$", tail):
                raise CiscoError(f"{self.device} остановил вывод на странице. Проверь настройки постраничного вывода.")
            if matcher.search(tail):
                text = terminal_text(received)
                match = matcher.search(text)
                if match:
                    return match

    def command(self, command, timeout, *, transition=False):
        previous = self.prompt
        matcher = MODE_PROMPT if transition else re.compile(r"(?:^|\n)(" + re.escape(previous) + r")[ \t]*$")
        try:
            self.process.stdin.write((command + "\n").encode("ascii"))
            self.process.stdin.flush()
        except BrokenPipeError as error:
            raise CiscoError("SSH-сессия закрылась до чтения команды.") from error
        match = self.read_prompt(matcher, timeout)
        prompt = match.group(1)
        hostname = prompt[:-1].split("(", 1)[0]
        if transition and not self.exec_prompt[:-1].startswith(hostname):
            raise CiscoError("Имя в приглашении Cisco изменилось во время SSH-сессии.")
        self.prompt = prompt
        lines = match.string[:match.start()].strip().splitlines()
        if lines and lines[0].strip() in (command, previous + command, previous + " " + command):
            lines.pop(0)
        return "\n".join(lines).strip()


def parse_table(text):
    rows, header, unparsed, reported = [], None, 0, None
    continuation = False
    for source in text.splitlines():
        line = source.strip()
        label = " ".join(line.lower().split())
        if label in HEADERS:
            header, continuation = HEADERS[label], False
            continue
        total = TOTAL.fullmatch(line)
        if total:
            reported, continuation = int(total.group(1)), False
            continue
        if not line or label.removesuffix(":") in TITLES or COUNTER.fullmatch(line) or re.fullmatch(r"[-+\s]+", line):
            continue
        if header is None:
            continue
        legacy, extras = header
        fields = line.removeprefix("*").split()
        if len(fields) >= 4 + extras:
            mac, kind, vlan = fields[:3] if legacy else (fields[1], fields[2], fields[0])
            ports = fields[3 + extras:]
            if MAC.fullmatch(mac) and ENTRY_TYPE.fullmatch(kind) and VLAN.fullmatch(vlan):
                rows.append({"vlan": "All" if vlan.lower() == "all" else vlan, "mac": mac.lower(),
                             "type": kind.upper(), "ports": re.split(r"[\s,]+", " ".join(ports).strip(", "))})
                continuation = line.endswith(",")
                continue
        more = re.split(r"[\s,]+", line.strip(", "))
        if continuation and source[:1].isspace() and all(PORT.fullmatch(port) for port in more):
            rows[-1]["ports"].extend(more)
            continuation = line.endswith(",")
        else:
            unparsed += 1
            continuation = False
    return {"entries": rows, "recognized": header is not None, "unparsed": unparsed, "reported": reported}


def disable_paging(session):
    pager = session.command("terminal length 0", 5)
    if UNSUPPORTED.search(pager) or DENIED.search(pager):
        raise CiscoError("Учётной записи нужна возможность отключить постраничный вывод в текущей SSH-сессии.")


def read_table(host, username, port, config=None):
    validate_endpoint(host, username, port)
    with ssh_session(host, username, port, config) as session:
        disable_paging(session)
        command = COMMANDS[0]
        raw = session.command(command, 16)
        if UNSUPPORTED.search(raw):
            command = COMMANDS[1]
            raw = session.command(command, 12)
        if DENIED.search(raw):
            raise CiscoError("Cisco отказал в выполнении команды просмотра таблицы MAC. Проверь права SSH-пользователя.")
        if UNSUPPORTED.search(raw) or not raw:
            raise CiscoError("Cisco не вернул таблицу MAC для команд IOS и IOS XE. Проверь модель и права пользователя.")
    return {**parse_table(raw), "command": command, "raw": raw, "devicePrompt": session.prompt,
            "checkedAt": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def parse_interfaces(text):
    interfaces, names, header, unparsed = [], set(), False, 0
    for raw in text.splitlines():
        line = raw.strip()
        if INTERFACE_HEADER.fullmatch(line):
            header = True
        elif header and line and not re.fullmatch(r"[-\s]+", line):
            row = INTERFACE_ROW.fullmatch(line)
            name = row[1] if row else ""
            if not row or not INTERFACE_NAME.fullmatch(name) or name.lower() in names:
                unparsed += 1
                continue
            names.add(name.lower())
            interfaces.append({"name": name, "status": " ".join(row[2].lower().split()),
                               "protocol": row[3].lower(), "description": row[4] or ""})
    if not header:
        raise CiscoError("Cisco не вернул распознаваемый список интерфейсов.")
    return interfaces, unparsed


def configure_terminal_display(session):
    disable_paging(session)
    output = session.command("terminal width 511", 5)
    if output:
        raise CiscoError("Не удалось настроить ширину вывода Cisco. Проверь права на terminal width 511.")


def interfaces_snapshot(session):
    output = session.command(INTERFACES_COMMAND, 12)
    if DENIED.search(output):
        raise CiscoError("Cisco отказал в чтении интерфейсов. Проверь права SSH-пользователя.")
    interfaces, unparsed = parse_interfaces(output)
    return {"interfaces": interfaces, "unparsed": unparsed, "canEdit": session.prompt.endswith("#") and not unparsed,
            "command": INTERFACES_COMMAND, "devicePrompt": session.prompt,
            "checkedAt": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def read_interfaces(host, username, port, config=None):
    validate_endpoint(host, username, port)
    with ssh_session(host, username, port, config) as session:
        configure_terminal_display(session)
        return interfaces_snapshot(session)


def selected_interface(snapshot, name):
    if snapshot["unparsed"]:
        raise CiscoError("Список интерфейсов прочитан не полностью. Перечитай его перед изменением.")
    row = next((row for row in snapshot["interfaces"] if row["name"] == name), None)
    if row is None:
        raise CiscoError("Выбранный интерфейс не найден в свежих показаниях Cisco.")
    return row


def set_description(host, username, port, interface, expected, description, config=None):
    validate_endpoint(host, username, port)
    if not INTERFACE_NAME.fullmatch(interface):
        raise CiscoError("Выбери интерфейс из списка Cisco и перечитай его описание.")
    if not DESCRIPTION.fullmatch(expected):
        raise CiscoError("Текущее описание доступно только для просмотра. Его формат не позволяет вернуть значение из NetSwarm.")
    if not DESCRIPTION.fullmatch(description):
        raise CiscoError("Допустимо до 240 латинских букв, цифр, пробелов и знаков . , _ : ( ) @ / + -")
    description = description.strip()
    with ssh_session(host, username, port, config) as session:
        if not session.exec_prompt.endswith("#"):
            raise CiscoError("Для изменения описания нужен SSH-вход с правами конфигурации и приглашением #.")
        configure_terminal_display(session)
        before = interfaces_snapshot(session)
        row = selected_interface(before, interface)
        if row["description"] != expected:
            raise CiscoError("Текущее описание изменилось. Перечитай интерфейсы и проверь новое значение.")
        if description == expected:
            return before

        opened = session.command("configure terminal", 5, transition=True)
        if not session.prompt.endswith("(config)#") or DENIED.search(opened) or UNSUPPORTED.search(opened):
            raise CiscoError("Cisco не открыл режим конфигурации. Проверь права SSH-пользователя.")
        opened = session.command("interface " + interface, 5, transition=True)
        if not session.prompt.endswith(("(config-if)#", "(config-subif)#")) or DENIED.search(opened) or UNSUPPORTED.search(opened):
            raise CiscoError("Cisco не открыл режим настройки выбранного интерфейса.")
        command = "description " + description if description else "no description"
        try:
            output = session.command(command, 5)
            if output:
                raise CiscoError("Cisco вернул сообщение при записи описания. Проверь права и формат.")
            session.command("end", 5, transition=True)
            if session.prompt != session.exec_prompt:
                raise CiscoError("Cisco не вернулся к приглашению привилегированного режима.")
            after = interfaces_snapshot(session)
            if selected_interface(after, interface)["description"] != description:
                raise CiscoError("Cisco прочитал значение, отличное от запрошенного.")
        except (CiscoError, OSError) as error:
            raise CiscoError("Изменение не подтверждено. Перечитай интерфейсы перед повтором. " + str(error)) from error

    return {**after, "change": {"interface": interface, "before": expected, "after": description}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--ssh-config", type=Path, help="Use a local OpenSSH configuration file.")
    parser.add_argument("--operation", choices=("mac", "interfaces", "description"), default="mac")
    parser.add_argument("--interface")
    parser.add_argument("--expected")
    parser.add_argument("--description")
    args = parser.parse_args()
    try:
        if args.operation == "description":
            if any(value is None for value in (args.interface, args.expected, args.description)):
                parser.error("Для записи нужны интерфейс, текущее и новое описание.")
            report = set_description(args.host, args.user, args.port, args.interface, args.expected,
                                     args.description, args.ssh_config)
        elif args.operation == "interfaces":
            report = read_interfaces(args.host, args.user, args.port, args.ssh_config)
        else:
            report = read_table(args.host, args.user, args.port, args.ssh_config)
    except (CiscoError, OSError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
