"""NetSwarm's versioned messages over length-prefixed TCP/TLS frames."""

import argparse
from dataclasses import dataclass
import ipaddress
import json
import math
import re
import socket
import ssl
import struct
import sys
import time
from pathlib import Path


VERSION = 1
PORT = 18765
MAX_FRAME = 256 * 1024
TIMEOUT = 3
MAX_BATCH = 16
PRESENCE_TTL = 15
CHECK_TTL = 20
ID = re.compile(r"[a-z][a-z0-9-]{0,31}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
HEX_ID = re.compile(r"[0-9a-f]{32}")
TOKEN_HASH = re.compile(r"[0-9a-f]{64}")
SERVICE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}")
DNS_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
HEADER = struct.Struct("!I")
NOTICES = {"service_unavailable", "service_available", "restart_requested", "restart_failed", "recovery_confirmed"}
CHECK_RESULTS = {"reachable", "unreachable", "unknown", "rate_limited"}
RECOVERY_STATES = {"monitoring", "measurement_unavailable", "paused", "detecting", "requesting", "verifying",
                   "cooldown", "exhausted", "restart_failed", "recovered", "restored"}


class WireError(ValueError):
    pass


def valid_id(value, pattern=ID):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def valid_port(value):
    return type(value) is int and 1 <= value <= 65535


def number(value, low=0, high=7258118400):
    return type(value) in (int, float) and low <= value <= high and math.isfinite(value)


def whole(value, low=0, high=2**53 - 1):
    return type(value) is int and low <= value <= high


def tls_context(server=False, ca=None):
    if server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=ca)
    # The Python bundled with macOS supports TLS 1.2. Newer libraries can negotiate TLS 1.3.
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _unique_object(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise WireError("Повторяющееся поле JSON.")
        fields[key] = value
    return fields


def _invalid_constant(_):
    raise WireError("Некорректное число JSON.")


def decode(data):
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    except WireError:
        raise
    except (ValueError, RecursionError) as error:
        raise WireError("Кадр должен содержать объект JSON в UTF-8.") from error
    if not isinstance(value, dict):
        raise WireError("Кадр должен содержать объект JSON.")
    return value


def encode(value):
    payload = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    if not 0 < len(payload) <= MAX_FRAME:
        raise WireError("Превышен размер кадра NetSwarm.")
    return HEADER.pack(len(payload)) + payload


def _read_exact(connection, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Истекло время чтения кадра NetSwarm.")
        connection.settimeout(remaining)
        chunk = connection.recv(min(size - len(data), 16384))
        if not chunk:
            raise WireError("Соединение прервано в середине кадра.")
        data.extend(chunk)
    return data


def receive(connection):
    deadline = time.monotonic() + TIMEOUT
    length, = HEADER.unpack(_read_exact(connection, HEADER.size, deadline))
    if not 0 < length <= MAX_FRAME:
        raise WireError("Недопустимый размер кадра NetSwarm.")
    return decode(_read_exact(connection, length, deadline))


def send(connection, message):
    connection.settimeout(TIMEOUT)
    connection.sendall(encode(message))


def read_config(path):
    with path.open("rb") as stream:
        contents = stream.read(MAX_FRAME + 1)
    if len(contents) > MAX_FRAME:
        raise WireError("Файл профиля слишком большой.")
    return decode(contents)


def relay_host(value):
    if isinstance(value, str) and 0 < len(value) <= 253:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            if all(DNS_NAME.fullmatch(label) for label in value.split(".")):
                return value
        else:
            if not address.is_unspecified and not address.is_multicast and getattr(address, "scope_id", None) is None:
                return str(address)
    raise WireError("Укажи DNS-имя или IP-адрес узла обмена, доступный агентам.")


def peer_target(value):
    if not isinstance(value, dict) or not isinstance(value.get("host"), str) or not valid_port(value.get("port")):
        raise WireError("Для проверки соседа нужны IPv4-адрес и порт его тестового сервиса.")
    address = ipaddress.IPv4Address(value["host"])
    if address.is_unspecified or address.is_multicast or address.is_reserved:
        raise WireError("Нужен адрес отдельного узла.")
    return str(address), value["port"]


@dataclass(frozen=True)
class Profile:
    identity: str
    role: str
    host: str
    port: int
    token: str
    certificate: str
    peers: dict

    @classmethod
    def load(cls, path, role):
        value = read_config(path)
        if (type(value.get("v")) is not int or value["v"] != VERSION or value.get("role") != role or not valid_id(value.get("id"))
                or not valid_id(value.get("token"), TOKEN) or not valid_port(value.get("port"))
                or not isinstance(value.get("ca"), str)):
            raise WireError("Выбери профиль NetSwarm нужной роли.")
        peers = value.get("peers", {})
        if not isinstance(peers, dict) or role == "observer" and peers:
            raise WireError("Неверный список соседних агентов.")
        if any(not valid_id(name) or name == value["id"] for name in peers):
            raise WireError("Неверный идентификатор соседнего агента.")
        targets = {name: peer_target(target) for name, target in peers.items()}
        return cls(value["id"], role, relay_host(value.get("host")), value["port"], value["token"], value["ca"], targets)


class Client:
    def __init__(self, profile):
        self.profile = profile
        self.context = tls_context(ca=profile.certificate)

    def request(self, operation, **data):
        profile = self.profile
        message = {"v": VERSION, "op": operation, "id": profile.identity, "token": profile.token, **data}
        with socket.create_connection((profile.host, profile.port), timeout=TIMEOUT) as connection:
            with self.context.wrap_socket(connection, server_hostname=profile.host) as channel:
                send(channel, message)
                response = receive(channel)
        if response.get("v") != VERSION or response.get("ok") is not True:
            error = response.get("error")
            explanations = {"auth": "Профиль не принят узлом обмена.", "version": "Узел обмена использует другую версию протокола.",
                            "format": "Узел обмена отклонил содержимое сообщения.", "storage": "Узел обмена не смог записать событие."}
            raise WireError(explanations.get(error, "Узел обмена вернул неверный ответ.") if isinstance(error, str)
                            else "Узел обмена вернул неверный ответ.")
        return response


def snapshot(value):
    if not isinstance(value, dict):
        raise WireError("Отсутствует состояние агента.")
    target, probe, recovery = value.get("target"), value.get("probe"), value.get("recovery")
    mode = value.get("effective_mode")
    if (value.get("lifecycle") not in ("running", "stopped") or not whole(value.get("pid"), 1)
            or not whole(value.get("starts"), 1) or not number(value.get("heartbeat_at"))
            or not isinstance(target, str) or len(target) > 32 or mode not in (None, "rules", "single", "team")):
        raise WireError("Неверное состояние агента.")
    ipv4, separator, port = target.rpartition(":")
    if not separator or not port.isascii() or not port.isdecimal() or len(port) > 5:
        raise WireError("Неверный адрес сервиса.")
    try:
        peer_target({"host": ipv4, "port": int(port)})
    except (ValueError, TypeError) as error:
        raise WireError("Неверный адрес сервиса.") from error
    result = {key: value[key] for key in ("lifecycle", "pid", "starts", "heartbeat_at", "target")}
    result["effective_mode"] = mode
    if probe is not None:
        if (not isinstance(probe, dict) or type(probe.get("ok")) is not bool or type(probe.get("measured")) is not bool
                or not number(probe.get("time"))):
            raise WireError("Неверное состояние HTTP-пробы.")
        result["probe"] = {key: probe[key] for key in ("ok", "measured", "time")}
    if recovery is not None:
        if (not isinstance(recovery, dict) or not isinstance(recovery.get("state"), str)
                or recovery["state"] not in RECOVERY_STATES or not valid_id(recovery.get("unit"), SERVICE_NAME)
                or (recovery.get("attempted_at") is not None and not number(recovery["attempted_at"]))):
            raise WireError("Неверное состояние восстановления.")
        result["recovery"] = {"state": recovery["state"], "unit": recovery["unit"], "attempted_at": recovery.get("attempted_at")}
    return result


def validate_event(value):
    if not isinstance(value, dict) or not valid_id(value.get("event_id"), HEX_ID) or not number(value.get("at")):
        raise WireError("Событию нужны идентификатор и время.")
    kind = value.get("kind")
    keys = {"event_id", "kind", "at"}
    if isinstance(kind, str) and kind in NOTICES:
        pass
    elif kind == "check_request" and valid_id(value.get("to")):
        keys.add("to")
    elif (kind == "check_result" and valid_id(value.get("to")) and valid_id(value.get("request_id"), HEX_ID)
          and isinstance(value.get("outcome"), str) and value["outcome"] in CHECK_RESULTS):
        keys.update(("to", "request_id", "outcome"))
    else:
        raise WireError("Тип или поля события не поддерживаются.")
    if set(value) != keys:
        raise WireError("В событии есть лишние поля.")
    return value


def main():
    parser = argparse.ArgumentParser(description="Узел обмена и протокол NetSwarm v1.")
    sub = parser.add_subparsers(dest="command", required=True)
    setup = sub.add_parser("init", help="Создать серверный и клиентские профили для стенда.")
    setup.add_argument("--output", type=Path, required=True)
    setup.add_argument("--host", required=True, help="Адрес или имя узла обмена для TLS и клиентов.")
    setup.add_argument("--port", type=int, default=PORT)
    setup.add_argument("--agent", required=True, action="append", metavar="ИМЯ=IP:ПОРТ")
    relay = sub.add_parser("relay", help="Запустить узел обмена агентами.")
    relay.add_argument("--config", type=Path, required=True)
    relay.add_argument("--bind", default="127.0.0.1", help="Локальный адрес, на котором слушает узел обмена.")
    observer = sub.add_parser("observe", help="Получить состояния и недавние события по профилю наблюдателя.")
    observer.add_argument("--profile", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "observe":
            profile = Profile.load(args.profile, "observer")
            response = Client(profile).request("observe")
            print(json.dumps({"records": response["records"], "timeline": response["timeline"], "relay": profile.host},
                             ensure_ascii=False, allow_nan=False))
        else:
            from wire_relay import initialize, serve

            if args.command == "init":
                initialize(args.output, args.host, args.port, args.agent)
                print(f"Профили созданы в {args.output.resolve()}")
            else:
                serve(args.config, args.bind)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"NetSwarm: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
