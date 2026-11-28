"""Replay NetSwarm telemetry with a rule baseline, one LLM agent, or a team."""

import argparse
import http.client
import ipaddress
from itertools import chain
import json
import math
import sys
import time
from pathlib import Path

from probe import summarize_samples


OBSERVATIONS = {
    "no_samples": "Журнал пуст.",
    "all_successful": "Все HTTP-пробы успешны.",
    "recovered": "После неудачной HTTP-пробы получен ответ.",
    "still_unavailable": "К концу журнала HTTP-сервис не восстановился.",
}
DIAGNOSES = {
    "route_changed": "В снимках маршрута изменился следующий узел.",
    "http_failure_unknown_cause": "Зафиксирован сбой HTTP. Причина по этим данным неизвестна.",
    "no_incident_observed": "По имеющимся измерениям инцидент не наблюдался.",
    "insufficient_data": "Для диагноза нужны дополнительные измерения.",
}
NEXT_CHECKS = {
    "monitor": "Продолжить наблюдение за HTTP-сервисом.",
    "compare_routes": "Сверить снимки маршрута и выходного порта на маршрутизаторе.",
    "collect_more": "Снять новые HTTP-пробы и состояние оборудования.",
}
VERDICTS = {"supported": "Выводы подтверждены журналом.", "review": "Выводы требуют проверки."}

ROLE_FIELDS = {
    "observer": {"observation": OBSERVATIONS},
    "diagnostician": {"diagnosis": DIAGNOSES, "next_check": NEXT_CHECKS},
    "verifier": {"verdict": VERDICTS},
    "single": {"observation": OBSERVATIONS, "diagnosis": DIAGNOSES,
               "next_check": NEXT_CHECKS, "verdict": VERDICTS},
}

OBSERVATION_PROMPT = (
    "Classify the HTTP log in this order: zero total samples => no_samples; open interruption at the end "
    "=> still_unavailable; one or more failures and a completed interruption => recovered; "
    "zero failures in a non-empty log => all_successful. Cite http."
)
DIAGNOSIS_PROMPT = (
    "Choose one diagnosis in this priority order. A recorded next-hop change supports route_changed, "
    "with routes evidence and compare_routes. Otherwise, failed HTTP requests support http_failure_unknown_cause, "
    "with http evidence and collect_more, including when the service later recovered. If the log is non-empty "
    "and has zero failures and no recorded route change, choose no_incident_observed and monitor. "
    "With no measurements, choose insufficient_data and collect_more. "
    "An HTTP failure alone does not identify a cable or router failure."
)
ROLE_PROMPTS = {
    "observer": OBSERVATION_PROMPT,
    "diagnostician": DIAGNOSIS_PROMPT,
    "verifier": "Check whether each previous decision follows from the measurements. Cite each evidence key "
                "used by those decisions. Choose supported if they agree with the log and review otherwise.",
    "single": OBSERVATION_PROMPT + " " + DIAGNOSIS_PROMPT
              + " Include a verdict after checking both conclusions. Cite all evidence used.",
}

ROLE_EXAMPLES = {
    "observer": (
        'Example: 9 samples, 2 failed, 1 completed interruption, none open. '
        'Output: {"observation":"recovered","evidence":["http"]}. '
        'Example: 8 samples, 0 failed. Output: {"observation":"all_successful","evidence":["http"]}.'
    ),
    "diagnostician": (
        'Example: 2 failed HTTP samples, no route snapshots. Output: '
        '{"diagnosis":"http_failure_unknown_cause","next_check":"collect_more","evidence":["http"]}. '
        'Example: BEFORE next hop 192.0.2.1, DURING next hop 192.0.2.2 for the same destination. Output: '
        '{"diagnosis":"route_changed","next_check":"compare_routes","evidence":["routes"]}.'
    ),
    "verifier": (
        'Example: the HTTP result is correct and the route change is correct. '
        'Output: {"verdict":"supported","evidence":["http","routes"]}.'
    ),
    "single": (
        'Example: 9 successful HTTP samples and different BEFORE/DURING next hops for the same destination. '
        'Output: {"observation":"all_successful","diagnosis":"route_changed","next_check":"compare_routes",'
        '"verdict":"supported","evidence":["http","routes"]}.'
    ),
}

ROUTE_FILES = {"before": "route-before.txt", "during": "route-backup.txt", "after": "route-after.txt"}


def read_samples(path):
    previous = 0
    previous_time = -math.inf
    target = None
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            try:
                row = json.loads(line)
                if not isinstance(row, dict) or type(row.get("ok")) is not bool:
                    raise ValueError("требуется логическое поле ok")
                sample = row.get("sample")
                timestamp = row.get("monotonic_s")
                if number == 1:
                    target = row.get("target")
                if row.get("target") != target:
                    raise ValueError("все HTTP-пробы должны относиться к одному адресу")
                if type(sample) is not int or sample <= previous:
                    raise ValueError("номера HTTP-проб должны возрастать")
                if type(timestamp) not in (int, float) or not math.isfinite(timestamp) or timestamp < previous_time:
                    raise ValueError("время HTTP-проб должно быть монотонным")
            except (ValueError, OverflowError) as error:
                raise ValueError(f"{path}:{number}: {error}") from error
            previous, previous_time = sample, timestamp
            yield row


def read_routes(folder, target):
    routes = {}
    for moment, name in ROUTE_FILES.items():
        try:
            with (folder / name).open(encoding="utf-8") as stream:
                fields = stream.readline().split()
            destination = str(ipaddress.IPv4Address(fields[0]))
            hop = str(ipaddress.IPv4Address(fields[fields.index("via") + 1]))
        except (FileNotFoundError, IndexError, ValueError):
            continue
        if target is None or destination == target:
            routes[moment] = {"destination": destination, "next_hop": hop, "source": name}
    return routes


def read_telemetry(path):
    is_run = path.is_dir()
    log = path / "probes.jsonl" if is_run else path
    samples = read_samples(log)
    first = next(samples, None)
    summary = summarize_samples(chain((first,), samples) if first is not None else samples)
    service = first.get("target") if first else None
    target = service.split(":", 1)[0] if isinstance(service, str) else None
    return {"http": summary, "routes": read_routes(path, target) if is_run else {}}


def route_changed(telemetry):
    before = telemetry["routes"].get("before")
    during = telemetry["routes"].get("during")
    return bool(before and during and before["destination"] == during["destination"]
                and before["next_hop"] != during["next_hop"])


def observe(telemetry):
    http = telemetry["http"]
    if http["open_interruption"]:
        return "still_unavailable"
    if http["failed"]:
        return "recovered"
    return "all_successful" if http["samples"] else "no_samples"


def diagnose(telemetry):
    if route_changed(telemetry):
        return "route_changed", "compare_routes"
    if telemetry["http"]["failed"]:
        return "http_failure_unknown_cause", "collect_more"
    if telemetry["http"]["samples"]:
        return "no_incident_observed", "monitor"
    return "insufficient_data", "collect_more"


def output_schema(role, evidence):
    fields = {key: {"type": "string", "enum": list(options)} for key, options in ROLE_FIELDS[role].items()}
    maximum = 1 if role in ("observer", "diagnostician") else len(evidence)
    fields["evidence"] = {"type": "array", "items": {"type": "string", "enum": evidence},
                          "minItems": 1, "maxItems": maximum}
    return {"type": "object", "properties": fields, "required": list(fields), "additionalProperties": False}


def validate_shape(reply, role, evidence):
    fields = ROLE_FIELDS[role]
    if not isinstance(reply, dict) or reply.keys() != (fields.keys() | {"evidence"}):
        raise ValueError(f"Агент {role} вернул неполный ответ")
    if any(not isinstance(reply[key], str) or reply[key] not in choices for key, choices in fields.items()):
        raise ValueError(f"Агент {role} вернул неизвестный код вывода")
    refs = reply["evidence"]
    if not isinstance(refs, list) or not 1 <= len(refs) <= 2 or any(ref not in evidence for ref in refs):
        raise ValueError(f"Агент {role} сослался на неизвестные данные")


def model_measurements(telemetry):
    http = telemetry["http"]
    measured = [f"http total samples: {http['samples']}", f"http failed samples: {http['failed']}",
                f"http successful samples: {http['successful']}",
                f"http completed interruptions: {len(http['observed_interruptions'])}",
                "http interruption still open at the end: " + ("yes" if http["open_interruption"] else "no")]
    measured.append("HTTP request failures were observed." if http["failed"] else "No HTTP request failures were observed.")
    routes = telemetry["routes"]
    if not routes:
        measured.append("No routing snapshots were recorded for this run.")
    for moment, route in routes.items():
        measured.append(f"routes {moment.upper()}: destination {route['destination']}, next hop {route['next_hop']}")
    if route_changed(telemetry):
        measured.append("The BEFORE and DURING snapshots show different next hops to the same destination.")
    return "\n".join(measured)


class LocalModel:
    def __init__(self, port, model, host="127.0.0.1"):
        self.port = port
        self.model = model
        self.host = host

    def decide(self, role, telemetry, previous):
        evidence = ["http", "routes"] if telemetry["routes"] else ["http"]
        schema = output_schema(role, evidence)
        instructions = ("Review the network measurements. " + ROLE_PROMPTS[role] + "\n" + ROLE_EXAMPLES[role]
                        + "\nApply these instructions to the new measurements in the user message.")
        content = ""
        if previous:
            content = "Previous agent outputs: " + json.dumps(previous) + "\n"
        content += "Measurements for this run:\n" + model_measurements(telemetry)
        reply = self.complete(instructions, content, schema)
        validate_shape(reply, role, evidence)
        return reply

    def complete(self, instructions, content, schema):
        payload = {
            "model": self.model, "temperature": 0, "max_tokens": 256,
            "messages": [{"role": "system", "content": instructions}, {"role": "user", "content": content}],
            "response_format": {"type": "json_schema", "schema": schema},
        }
        server = http.client.HTTPConnection(self.host, self.port, timeout=60)
        try:
            server.request("POST", "/v1/chat/completions", json.dumps(payload), {"Content-Type": "application/json"})
            response = server.getresponse()
            if response.status != 200:
                raise ValueError(f"Локальная модель вернула HTTP {response.status}")
            result = json.loads(response.read(1024 * 1024))
            reply = json.loads(result["choices"][0]["message"]["content"])
        except (OSError, http.client.HTTPException) as error:
            raise ValueError(f"Не удалось ответить через llama-server на {self.host}:{self.port}: {error}") from error
        except (KeyError, IndexError, TypeError, json.JSONDecodeError) as error:
            raise ValueError("Локальная модель вернула некорректный JSON") from error
        finally:
            server.close()
        return reply


def check_findings(observation, diagnosis, telemetry):
    problems = []
    if observation["observation"] != observe(telemetry) or "http" not in observation["evidence"]:
        problems.append("Наблюдение не подтверждается HTTP-пробами.")
    expected, _ = diagnose(telemetry)
    finding = diagnosis["diagnosis"]
    if finding == "route_changed":
        supported = route_changed(telemetry) and "routes" in diagnosis["evidence"]
    elif finding == "http_failure_unknown_cause":
        supported = telemetry["http"]["failed"] > 0 and "http" in diagnosis["evidence"]
    else:
        supported = finding == expected and "http" in diagnosis["evidence"]
    if not supported:
        problems.append("Диагноз не подтверждается указанными измерениями.")
    return problems


def analyze(mode, telemetry, model=None):
    start = time.monotonic()
    roles = {}
    if mode == "rules":
        finding, followup = diagnose(telemetry)
        observation = {"observation": observe(telemetry), "evidence": ["http"]}
        diagnosis = {"diagnosis": finding, "next_check": followup,
                     "evidence": ["routes"] if finding == "route_changed" else ["http"]}
        verification = {"verdict": "supported", "evidence": list(dict.fromkeys(observation["evidence"] + diagnosis["evidence"]))}
        roles = {"observer": observation, "diagnostician": diagnosis, "verifier": verification}
    elif mode == "single":
        observation = diagnosis = verification = model.decide("single", telemetry, {})
        roles["single"] = observation
    else:
        observation = model.decide("observer", telemetry, roles)
        roles["observer"] = observation
        diagnosis = model.decide("diagnostician", telemetry, roles)
        roles["diagnostician"] = diagnosis
        verification = model.decide("verifier", telemetry, roles)
        roles["verifier"] = verification

    problems = check_findings(observation, diagnosis, telemetry)
    cited = set(observation["evidence"] + diagnosis["evidence"])
    if verification["verdict"] == "supported" and not cited.issubset(verification["evidence"]):
        problems.append("Проверяющий пропустил часть данных, на которые сослались агенты.")
    supported = not problems and verification["verdict"] == "supported"
    verdict = "supported" if supported else "review"
    conclusion = {"verdict": VERDICTS[verdict]}
    if supported:
        conclusion.update(observation=OBSERVATIONS[observation["observation"]],
                          diagnosis=DIAGNOSES[diagnosis["diagnosis"]],
                          next_check=NEXT_CHECKS[diagnosis["next_check"]])
    findings = {role: {field: labels[decision[field]] for field, labels in ROLE_FIELDS[role].items()}
                for role, decision in roles.items()}
    return {"mode": mode, "model": model.model if model else None, "telemetry": telemetry,
            "agents": roles, "findings": findings, "verdict": verdict, "validation_issues": problems, "conclusion": conclusion,
            "analysis_ms": round((time.monotonic() - start) * 1000, 3)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Каталог прогона Lima или путь к журналу HTTP-проб JSONL")
    parser.add_argument("--mode", choices=("rules", "single", "team"), default="team")
    parser.add_argument("--port", type=int, default=11435, help="Порт локального llama-server")
    parser.add_argument("--model", default="netswarm-local", help="Псевдоним модели в llama-server")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port должен быть от 1 до 65535")
    try:
        telemetry = read_telemetry(args.input)
        model = None if args.mode == "rules" else LocalModel(args.port, args.model)
        result = analyze(args.mode, telemetry, model)
    except (OSError, ValueError) as error:
        print(f"NetSwarm: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
