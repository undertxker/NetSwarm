"""Translate a request and manage supported KeeneticOS settings over OpenSSH."""

import argparse
import ipaddress
import json
import re
import signal
import sys

from agents import LocalModel
from cisco_switch import CiscoSession, ssh_session, validate_endpoint

if __package__:
    from .agent_bridge import EXTERNAL_PORT, LOCAL_MODEL, local_model, terminate
else:
    from agent_bridge import EXTERNAL_PORT, LOCAL_MODEL, local_model, terminate


DESCRIPTION = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()\-]{0,63}")
MODEL_ID = re.compile(r"KN-[0-9]{4}", re.IGNORECASE)
COMMAND_ERROR = re.compile(r"(?im)^\s*(?:Command::Base error|Core::Configurator error|Error:|Access denied)")
SAVE_RESPONSE = re.compile(r"(?im)^\s*(?:Core::ConfigurationSaver:\s*)?(?:Saving configuration|Configuration (?:saved|has been saved)|The system configuration (?:is|has been) saved)\b")

PLAN_SCHEMA = {
    "type": "object",
    "properties": {
        "action": {"type": "string", "enum": ["info", "set_description", "unsupported"]},
        "description": {"type": "string"},
    },
    "required": ["action", "description"],
    "additionalProperties": False,
}


class KeeneticSession(CiscoSession):
    device = "Keenetic"
    initial_prompt = re.compile(r"(?:^|\n)(\(config\)>)[ \t]*$")
    prompt_help = "приглашение KeeneticOS"


def valid_description(value):
    return isinstance(value, str) and value == value.strip() and DESCRIPTION.fullmatch(value) is not None


def plan_request(model, request):
    instructions = (
        "Classify one Russian or English request for a Keenetic router. "
        "Use info for reading the device model, firmware or description. "
        "Use set_description only for an explicit request to change the device's description with a specific value. "
        "Copy that value exactly, stripping enclosing quotes. Every other operation, including hostname and Wi-Fi SSID, "
        "is unsupported. Use an empty description for info and unsupported. "
        'Examples: "Покажи модель роутера" -> {"action":"info","description":""}. '
        '"Задай описание Lab-Router" -> {"action":"set_description","description":"Lab-Router"}.'
    )
    plan = model.complete(instructions, request, PLAN_SCHEMA)
    if not isinstance(plan, dict) or set(plan) != {"action", "description"}:
        raise ValueError("Локальная модель вернула непонятный план.")
    action, value = plan["action"], plan["description"]
    if action == "set_description" and valid_description(value) and value in request:
        return plan
    if action == "info" and value == "":
        return plan
    return {"action": "unsupported", "description": ""}


def command(session, text):
    output = session.command(text, 6)
    if COMMAND_ERROR.search(output):
        raise ValueError("Keenetic отклонил команду. Проверь права и поддержку команды в KeeneticOS.")
    return output


def read_info(session):
    output = command(session, "show version")
    fields = {}
    for line in output.splitlines():
        key, separator, value = line.strip().partition(":")
        if separator and key in {"vendor", "hw_id", "device", "release", "description"}:
            fields[key] = value.strip()
    model = fields.get("hw_id", "")
    if fields.get("vendor", "").casefold() != "keenetic" or not MODEL_ID.fullmatch(model) or not fields.get("description"):
        raise ValueError("SSH-ответ не подтвердил модель и описание Keenetic.")
    return {"model": model.upper(), "device": fields.get("device", "")[:80],
            "firmware": fields.get("release", "")[:80], "description": fields["description"][:240]}


def update_description(session, expected, new_value):
    if not valid_description(new_value):
        raise ValueError("Описание должно содержать от 1 до 64 латинских букв, цифр, пробелов или знаков ._()-.")
    original = read_info(session)
    if original["description"] != expected:
        raise ValueError("Описание изменилось после чтения. Запусти проверку ещё раз.")
    if original["description"] == new_value:
        return {**original, "changed": False}
    command(session, f'system description "{new_value}"')
    updated = read_info(session)
    if updated["description"] != new_value:
        raise ValueError("Keenetic не подтвердил новое описание. Перечитай состояние устройства.")
    if not SAVE_RESPONSE.search(command(session, "system configuration save")):
        raise ValueError("Новое описание видно на устройстве. Keenetic не подтвердил сохранение.")
    return {**updated, "changed": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "info", "set_description"))
    parser.add_argument("--runtime")
    parser.add_argument("--weights")
    parser.add_argument("--host")
    parser.add_argument("--bind")
    parser.add_argument("--user")
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--expected")
    parser.add_argument("--description")
    options = parser.parse_args()
    try:
        if options.action == "plan":
            request = sys.stdin.read(801).strip()
            if not 1 <= len(request) <= 800:
                raise ValueError("Укажи задачу длиной до 800 символов.")
            if options.runtime and options.weights:
                with local_model(options.runtime, options.weights) as model:
                    result = plan_request(model, request)
            else:
                result = plan_request(LocalModel(EXTERNAL_PORT, LOCAL_MODEL), request)
        else:
            ipaddress.IPv4Address(options.host)
            ipaddress.IPv4Address(options.bind)
            validate_endpoint(options.host, options.user or "", options.port)
            with ssh_session(options.host, options.user, options.port, session_type=KeeneticSession,
                             bind_address=options.bind) as session:
                result = read_info(session) if options.action == "info" else update_description(
                    session, options.expected, options.description)
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    sys.exit(main())
