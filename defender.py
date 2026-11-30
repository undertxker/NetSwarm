"""Audit Containerlab configuration and NetSwarm's local Lima containers."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

from openwrt_audit import audit_firewall
from transit_lab import isolation_status

MAX_CONFIG = 1024 * 1024
SELF_SIGNED_CERTIFICATE = 18  # OpenSSL X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
HOSTNAME_MISMATCH = 62        # OpenSSL X509_V_ERR_HOSTNAME_MISMATCH
PORT = re.compile(r"(?:(?P<ip>\[[0-9a-fA-F:]+\]|[0-9]+(?:\.[0-9]+){3}):)?(?:(?P<host>[0-9]{0,5}):)?"
                  r"(?P<target>[0-9]{1,5})(?P<protocol>/(?:tcp|udp|sctp))?\Z")
LABS = {"netswarm", "nsagents"}
RULE_NAMES = {"published_port": "Публикация портов", "unresolved_port": "Публикация для ручной проверки",
              "host_network": "Сеть хоста", "host_pid": "Процессы хоста", "privileged": "Привилегии контейнера",
              "host_mount": "Критичные монтирования", "mac_firewall": "Брандмауэр macOS",
              "mac_listeners": "Службы Mac на сетевых интерфейсах", "cleartext_http": "Настройки HTTP",
              "cleartext_snmp": "Настройки SNMPv2c", "announced_http": "Объявленные HTTP-службы",
              "mac_stealth": "Скрытый режим брандмауэра Mac", "mac_signed_apps": "Исключения для подписанных приложений Mac",
              "router_default_input": "Входящая политика роутера", "router_default_forward": "Межзонная пересылка роутера",
              "router_wan_input": "Внешний доступ к роутеру", "router_wan_allow": "Исключения для внешнего входа",
              "router_dnat": "Публикации DNAT", "router_isolation": "Изоляция сегментов",
              "transit_ipv4": "Изоляция IPv4", "transit_ipv6": "Изоляция IPv6",
              "transit_certificate": "Подлинность TLS-сервиса", "transit_integrity": "Целостность сообщения",
              "transit_replay": "Защита от повтора"}
DOCKER_FIELDS = ('{"name":{{json .Name}},"lab":{{json (index .Config.Labels "containerlab")}},'
                 '"running":{{json .State.Running}},"privileged":{{json .HostConfig.Privileged}},'
                 '"network":{{json .HostConfig.NetworkMode}},"pid":{{json .HostConfig.PidMode}},'
                 '"ports":{{json .NetworkSettings.Ports}},"mounts":{{json .Mounts}}}')

# Read scalars and source coordinates with the macOS YAML parser. No includes or interpolation.
PARSE_YAML = r'''
require 'json'
require 'psych'
def keys(node)
  if node.is_a?(Psych::Nodes::Mapping)
    names = node.children.each_slice(2).map do |key, _|
      abort 'Поддерживаются только простые ключи YAML.' unless key.is_a?(Psych::Nodes::Scalar)
      key.value
    end
    abort 'Файл содержит повторяющиеся ключи YAML.' unless names.uniq == names
  end
  (node.children || []).each { |child| keys(child) }
end
def field(node, key)
  return nil unless node.is_a?(Psych::Nodes::Mapping)
  node.children.each_slice(2) { |name, value| return value if name.value == key }
  nil
end
begin
  source = STDIN.read.force_encoding('UTF-8')
  documents = Psych.parse_stream(source).children
  abort 'Ожидается один документ YAML.' unless documents.length == 1
  root = documents.first.root
  abort 'Ожидается корневой объект YAML.' unless root.is_a?(Psych::Nodes::Mapping)
  keys(root)
  values = Psych.safe_load(source, [], [], false)
  nodes = field(field(root, 'topology'), 'nodes')
  locations = {}
  if nodes.is_a?(Psych::Nodes::Mapping)
    nodes.children.each_slice(2) do |name, node|
      ports = field(node, 'ports')
      next unless ports.is_a?(Psych::Nodes::Sequence)
      locations[name.value] = ports.children.map do |entry|
        value = entry.value if entry.is_a?(Psych::Nodes::Scalar)
        [entry.start_line, entry.start_column, entry.end_line, entry.end_column, value]
      end
    end
  end
  puts JSON.generate([values, locations])
rescue Psych::Exception, ArgumentError, SystemStackError
  abort 'Не удалось прочитать YAML. Проверь синтаксис, ссылки YAML и типы значений.'
end
'''


def command(arguments, *, data=None, env=None, timeout=12):
    result = subprocess.run(arguments, input=data, env=env, timeout=timeout,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace").strip().splitlines()
        reason = next((line for line in detail if line.startswith("panic:")), detail[-1] if detail else "Не удалось прочитать данные.")
        raise ValueError(reason[:280])
    return result.stdout


def read_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Выбери обычный файл топологии.")
        data = handle.read(MAX_CONFIG + 1)
    if len(data) > MAX_CONFIG:
        raise ValueError("Размер файла топологии превышает 1 МБ.")
    return data, stat.S_IMODE(info.st_mode) & 0o777


def finding(node, rule, title, evidence, advice, *, level="warning", fix=None):
    return dict(node=node, rule=rule, title=title, evidence=evidence, advice=advice, level=level, fix=fix)


def host_findings(name, network, privileged, mounts, pid=None):
    result = []
    if network == "host":
        result.append(finding(name, "host_network", "Общая сеть с хостом", "network-mode = host",
                              "Проверь, нужна ли узлу сеть хоста. При возможности перенеси его в отдельную сеть."))
    if privileged is True:
        result.append(finding(name, "privileged", "Привилегированный контейнер", "privileged = true",
                              "Проверь минимальный набор прав. Маршрутизация может требовать отдельных capabilities."))
    if pid == "host":
        result.append(finding(name, "host_pid", "Общее пространство процессов с хостом", "pid-mode = host",
                              "Используй отдельное пространство процессов, если режим хоста не требуется."))
    for source in sorted(set(mounts) & {"/", "/var/run/docker.sock", "/run/docker.sock"}):
        result.append(finding(name, "host_mount", "Монтирование критичного ресурса хоста", source,
                              "Убери монтирование, если сервису не нужен доступ к этому ресурсу.", level="high"))
    return result


def bind_address(value):
    if not value:
        return None
    return ipaddress.ip_address(value.strip("[]"))


def port_finding(name, address, evidence, fix=None):
    if address and (address.is_loopback or getattr(address, "ipv4_mapped", None) and address.ipv4_mapped.is_loopback):
        return None
    if address is None:
        title, level = "У публикации порта не задан адрес хоста", "warning"
        advice = "Укажи адрес явно. Без него границы доступа зависят от настроек сети Docker."
    elif address.is_unspecified:
        title, level = "Порт опубликован на всех интерфейсах", "high"
        advice = "Ограничь публикацию адресом хоста, через который сервис должен быть доступен."
    else:
        title, level = "Порт опубликован на сетевом адресе хоста", "warning"
        advice = "Сверь назначение адреса и требования к доступу к сервису."
    return finding(name, "published_port", title, evidence, advice, level=level, fix=fix)


def container_checks(findings, unit_count, port_count, *, live):
    counts = Counter(item["rule"] for item in findings)
    evidence = "Снимок Docker inspect" if live else "Объявленные настройки контейнерных узлов Containerlab"

    def row(rule, title, expected, actual, *, source=evidence, incomplete=False):
        status = "attention" if counts[rule] else "unknown" if incomplete or not unit_count else "pass"
        return dict(id=rule, title=title, expected=expected, actual=actual, status=status, evidence=source)

    unknown_ports = counts["unresolved_port"]
    ports = f"Публикаций: {port_count} · требуют проверки: {counts['published_port']} · не разобрано: {unknown_ports}"
    return [
        row("published_port", "Публикация портов", "Локальные службы привязаны к loopback. Для остальных сверяется область доступа.",
            ports, incomplete=bool(unknown_ports)),
        row("privileged", "Привилегированный режим", "Режим privileged выключен. Для его включения требуется обоснование.",
            f"Режим privileged включён явно или по умолчанию: {counts['privileged']} из {unit_count}"),
        row("host_network", "Сеть хоста", "Использование сетевого режима host требует обоснования.",
            f"Режим host: {counts['host_network']} из {unit_count}"),
        row("host_pid", "Процессы хоста", "Доступ к пространству процессов хоста требует обоснования.",
            f"Режим host: {counts['host_pid']} из {unit_count}"),
        row("host_mount", "Критичные монтирования", "Не смонтированы корень файловой системы хоста и сокет Docker.",
            f"Критичных монтирований: {counts['host_mount']}",
            source=evidence if live else "Прямые записи binds в узлах. Действующие монтирования проверяются в Lima."),
    ]


def config_audit(data):
    source = data.decode("utf-8")
    config, locations = json.loads(command(["/usr/bin/ruby", "-e", PARSE_YAML], data=data))
    topology = config.get("topology") if isinstance(config, dict) else None
    nodes = topology.get("nodes") if isinstance(topology, dict) else None
    if not isinstance(nodes, dict) or not nodes or len(nodes) > 250:
        raise ValueError("Ожидается топология Containerlab с 1–250 узлами в topology.nodes.")
    lines = re.split(r"(?<=\n)", source)
    defaults = topology.get("defaults") or {}
    kinds = topology.get("kinds") or {}
    groups = topology.get("groups") or {}
    if not all(isinstance(item, dict) for item in (defaults, kinds, groups)):
        raise ValueError("Проверь настройки defaults, kinds и groups.")
    findings, edits = [], []
    unit_count = port_count = 0
    for name, node in nodes.items():
        if not isinstance(name, str) or not isinstance(node, dict):
            raise ValueError("В topology.nodes ожидаются именованные узлы с настройками.")
        kind = node.get("kind") or defaults.get("kind")
        if kind in ("bridge", "ovs-bridge", "host"):
            continue
        unit_count += 1
        group = node.get("group")
        layers = [node, groups.get(group), kinds.get(kind), defaults]
        active = {}
        for layer in reversed(layers):
            if isinstance(layer, dict):
                active.update(layer)
        # Only report direct socket/root binds here. Docker inspect confirms effective mounts.
        mounts = [item.partition(":")[0] for item in node.get("binds") or [] if isinstance(item, str)]
        findings.extend(host_findings(name, active.get("network-mode"), active.get("privileged"), mounts,
                                      active.get("pid-mode")))
        if active.get("privileged") is None:
            findings.append(finding(name, "privileged", "Привилегии по умолчанию",
                                    "privileged не задан · стандартное значение Containerlab: true",
                                    "Сверь флаг у работающего контейнера и проверь, какие права нужны узлу."))
        ports = node.get("ports") or []
        if not isinstance(ports, list):
            raise ValueError("Поле ports должно быть списком.")
        port_count += len(ports)
        for index, (line, start, end_line, end, value) in enumerate(locations.get(name, [])):
            match = PORT.fullmatch(value or "")
            try:
                address = bind_address(match["ip"]) if match else None
            except ValueError:
                match = None
            if not match or not 1 <= int(match["target"]) <= 65535 or (
                    match["host"] and not 0 <= int(match["host"]) <= 65535):
                findings.append(finding(name, "unresolved_port", "Публикация требует ручной проверки",
                                        f"ports[{index}] · строка {line + 1}",
                                        "Проверь диапазон, переменную или прокси и фактический адрес публикации."))
                continue
            fix = None
            if line == end_line and (address is None or address.is_unspecified) and active.get("network-mode") != "host":
                local = "[::1]" if address and address.version == 6 else "127.0.0.1"
                fix = f"{local}:{match['host'] or ''}:{match['target']}{match['protocol'] or ''}"
            item = port_finding(name, address, f"{value} · строка {line + 1}", fix)
            if item:
                findings.append(item)
                if fix:
                    edits.append((line, start, end, json.dumps(fix)))
    for line, start, end, value in sorted(edits, reverse=True):
        lines[line] = lines[line][:start] + value + lines[line][end:]
    return findings, "".join(lines).encode("utf-8"), (len(nodes), unit_count, port_count)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def atomic_replace(path, data, mode, expected):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".netswarm-", delete=False) as handle:
        temp = Path(handle.name)
        try:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            if expected is None:
                os.link(temp, path)
            else:
                if read_file(path)[0] != expected:
                    raise ValueError("Файл изменился. Запусти проверку ещё раз.")
                os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def file_report(path, action, expected):
    current, mode = read_file(path)
    backup = path.with_name(path.name + ".netswarm.bak")
    try:
        original, _ = read_file(backup)
    except FileNotFoundError:
        original = None
    findings, revised, coverage = config_audit(current)
    if action != "audit" and digest(current) != expected:
        raise ValueError("Файл изменился. Запусти проверку ещё раз.")
    event = None
    if action == "apply":
        if current == revised:
            raise ValueError("В файле нет доступных исправлений.")
        verified, leftover, coverage = config_audit(revised)
        if revised != leftover:
            raise ValueError("Повторная проверка не подтвердила исправления.")
        if original is None:
            atomic_replace(backup, current, 0o600, None)
            original = current
        if original != current:
            raise ValueError("Уже существует резервная копия другой версии этого файла.")
        atomic_replace(path, revised, mode, current)
        event = {"action": "applied", "changes": [dict(node=item["node"], before=item["evidence"], after=item["fix"])
                                                  for item in findings if item["fix"]]}
        current, findings, revised = revised, verified, leftover
    elif action == "rollback":
        if original is None or current == original or config_audit(original)[1] != current:
            raise ValueError("Текущий файл отличается от версии, созданной агентом. Резервная копия сохранена.")
        restored, candidate, coverage = config_audit(original)
        atomic_replace(path, original, mode, current)
        current, findings, revised = original, restored, candidate
        event = {"action": "restored"}
    rollback = original is not None and current != original and config_audit(original)[1] == current
    count, unit_count, port_count = coverage
    return {"source": "file", "name": path.name, "count": count, "findings": findings,
            "criteriaVersion": 1, "checks": container_checks(findings, unit_count, port_count, live=False),
            "fingerprint": digest(current), "canApply": current != revised and original in (None, current),
            "canRollback": rollback, "backup": backup.name if original is not None else None, "event": event}


def live_report(lima, home):
    prefix = [lima, "shell", "--tty=false", "--workdir", "/tmp", "netswarm", "sudo", "-n", "docker"]
    env = {**os.environ, "LIMA_HOME": home}
    names = command(prefix + ["ps", "--filter", "label=containerlab", "--format", "{{.Names}}"], env=env).decode().splitlines()
    names = [name for name in names if re.fullmatch(r"clab-(?:netswarm|nsagents)-[A-Za-z0-9_.-]+", name)]
    if not names:
        raise ValueError("В Lima нет работающих контейнеров NetSwarm. Сначала запусти стенд.")
    raw = command(prefix + ["inspect", "--type", "container", "--format", DOCKER_FIELDS, *names], env=env)
    rows = sorted(map(json.loads, raw.splitlines()), key=lambda row: row["name"])
    findings = []
    count = port_count = 0
    for row in rows:
        if row["lab"] not in LABS or not row["running"]:
            continue
        count += 1
        name = row["name"].lstrip("/")
        findings.extend(host_findings(name, row["network"], row["privileged"],
                                      [mount["Source"] for mount in row["mounts"] or [] if mount["Type"] == "bind"],
                                      row["pid"]))
        for port, bindings in sorted((row["ports"] or {}).items()):
            for binding in bindings or []:
                port_count += 1
                item = port_finding(name, bind_address(binding["HostIp"]),
                                    f"{binding['HostIp']} · {binding['HostPort']} → {port}")
                if item:
                    findings.append(item)
    if not count:
        raise ValueError("Контейнеры остановились во время проверки. Обнови снимок.")
    version = command(prefix + ["version", "--format", "{{.Server.Version}}"], env=env).decode().strip()
    return {"source": "live", "name": "NetSwarm · Lima", "count": count, "findings": findings, "docker": version,
            "criteriaVersion": 1, "checks": container_checks(findings, count, port_count, live=True)}


def transit_report(lima, home):
    script = Path(__file__).with_name("transit_lab.py").read_bytes()
    args = [lima, "shell", "--tty=false", "--workdir", "/tmp", "netswarm", "sudo", "-n",
            "/usr/bin/timeout", "--signal=TERM", "--kill-after=7s", "32s", "/usr/bin/python3", "-B", "-"]
    trial = json.loads(command(args, data=script, env={**os.environ, "LIMA_HOME": home}, timeout=43))
    samples = trial["samples"]
    if [sample["family"] for sample in samples] != [4, 6]:
        raise ValueError("Прогон должен содержать отдельные результаты IPv4 и IPv6.")
    checks, findings = [], []
    outcomes = {"success": "ответ получен", "timeout": "тайм-аут", "certificate_rejected": "сертификат отклонён",
                "unexpected_response": "ответ отличается от контрольного", "connection_error": "ошибка соединения"}

    def check(rule, title, expected, actual, status, evidence):
        checks.append(dict(id=rule, title=title, expected=expected, actual=actual, status=status, evidence=evidence))
        if status == "attention":
            findings.append(finding("Пробный стенд Lima", rule, title, actual,
                                    "Сверь ожидаемое поведение с показаниями прогона."))

    for sample in samples:
        family = sample["family"]
        admin = sample["adminBefore"]["outcome"]
        guest_http = sample["guestHTTP"]["outcome"]
        guest_https = sample["guestHTTPS"]["outcome"]
        after = sample["adminAfter"]["outcome"]
        delta = sample["denyCounterAfter"] - sample["denyCounterBefore"]
        status = isolation_status(admin, guest_http, guest_https, after, delta)
        actual = (f"HTTPS из гостевой зоны — {outcomes[guest_https]}. Счётчик блокировки +{delta}. "
                  f"HTTP из гостевой зоны — {outcomes[guest_http]}. "
                  f"HTTPS из зоны управления до и после — {outcomes[admin]}, {outcomes[after]}.")
        check(f"transit_ipv{family}", f"Изоляция защищённой службы по IPv{family}",
              "Гостевой HTTPS заблокирован, контрольные разрешённые запросы успешны.", actual, status,
              "Обычные HTTP/HTTPS-пробы и счётчик подходящего правила nftables")

    check("transit_http", "Участок с открытым HTTP", "Доступный HTTP-участок отмечен как передача без защиты TLS.",
          " · ".join(f"IPv{row['family']} — {outcomes[row['guestHTTP']['outcome']]}" for row in samples),
          "observed" if any(row["guestHTTP"]["outcome"] == "success" for row in samples) else "unknown",
          "Контрольный запрос к тестовой HTTP-службе. Трафик устройств пользователя не собирался.")

    ready = all(row["adminBefore"].get("tls") == "TLSv1.3" and row["adminAfter"].get("tls") == "TLSv1.3" and
                row["adminBefore"]["outcome"] == row["adminAfter"]["outcome"] == "success" for row in samples)
    negative = [row[key]["outcome"] for row in samples for key in ("wrongName", "untrusted")]
    identity_rejected = all(row["wrongName"].get("verifyCode") == HOSTNAME_MISMATCH and
                            row["untrusted"].get("verifyCode") == SELF_SIGNED_CERTIFICATE for row in samples)
    status = "attention" if {"success", "unexpected_response"}.intersection(negative) else "pass" if ready and identity_rejected else "unknown"
    check("transit_certificate", "Доверие к сертификату и имя TLS-сервиса",
          "Доверенный сервер отвечает по TLS 1.3. Чужое имя и недоверенный сертификат отклоняются.",
          " · ".join(f"IPv{row['family']} — {row['adminBefore'].get('tls') or 'TLS не подтверждён'}, "
                     f"другое имя: {outcomes[row['wrongName']['outcome']]}, "
                     f"без доверия: {outcomes[row['untrusted']['outcome']]}" for row in samples),
          status, "TLS-клиент проверяет цепочку доверия и имя. Используется временный сертификат стенда.")

    integrity = trial["messageIntegrity"]
    check("transit_integrity", "Целостность сообщения на уровне приложения",
          "Исходное сообщение принимается, изменённый образец с прежним тегом отклоняется.",
          "Исходный образец принят, изменённый отклонён" if integrity["original"] == "accepted" and
          integrity["changed"] == "integrity_rejected" else "Получен неожиданный результат проверки целостности",
          "pass" if integrity["original"] == "accepted" and integrity["changed"] == "integrity_rejected" else "attention",
          "Локальные образцы и HMAC-SHA256. Изменённый образец не передаётся по сети.")
    check("transit_replay", "Повтор уже принятого сообщения", "Один идентификатор сообщения используется один раз.",
          "Повтор отклонён" if integrity["repeat"] == "replay_rejected" else "Повтор не был отклонён как повтор",
          "pass" if integrity["repeat"] == "replay_rejected" else "attention",
          "Локальная проверка одноразового идентификатора. Срок хранения и перезапуск сервиса не проверяются.")
    return {"source": "transit", "name": "Защита данных в передаче · Lima", "count": len(samples),
            "criteriaVersion": 1, "checks": checks, "findings": findings, "transit": trial}


def model_priority(summary):
    if not isinstance(summary, dict) or not summary or any(
            key not in RULE_NAMES or type(count) is not int or count < 1 for key, count in summary.items()):
        raise ValueError("Сначала запусти проверку с замечаниями.")
    model = "qwen3.5-9b"
    schema = {"type": "object", "properties": {"priority": {"type": "array", "minItems": 1, "maxItems": 3,
              "items": {"type": "string", "enum": list(summary)}}}, "required": ["priority"],
              "additionalProperties": False}
    request = {
        "model": model, "temperature": 0, "max_tokens": 1024, "reasoning_effort": "none",
        "messages": [
            {"role": "system", "content": "Rank up to three observed configuration risk categories by defensive remediation priority. "
                                         "Return only distinct rule IDs from the provided list, highest priority first."},
            {"role": "user", "content": json.dumps(summary)},
        ],
        "response_format": {"type": "json_schema", "json_schema": {"name": "priority", "strict": True, "schema": schema}},
    }
    connection = http.client.HTTPConnection("127.0.0.1", 1234, timeout=35)
    try:
        connection.request("POST", "/v1/chat/completions", json.dumps(request), {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"LM Studio вернул HTTP {response.status}. Проверь, что загружена Qwen3.5 9B.")
        reply = json.loads(response.read(1024 * 1024))["choices"][0]["message"]["content"]
        priorities = json.loads(reply)["priority"]
        if not isinstance(priorities, list) or not 1 <= len(priorities) <= 3 or any(
                not isinstance(item, str) or item not in summary for item in priorities):
            raise ValueError("Ответ Qwen не совпал с подтверждёнными категориями проверки.")
        return {"model": model, "priority": [RULE_NAMES[rule] for rule in dict.fromkeys(priorities)]}
    except (OSError, http.client.HTTPException) as error:
        raise ValueError("Запусти локальный сервер LM Studio на 127.0.0.1:1234 и загрузи Qwen3.5 9B.") from error
    except (IndexError, KeyError, TypeError, json.JSONDecodeError) as error:
        raise ValueError("LM Studio вернул неполный отчёт Qwen. Повтори запрос.") from error
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("audit", "apply", "rollback"):
        sub = commands.add_parser(action)
        sub.add_argument("path", type=Path)
        if action != "audit":
            sub.add_argument("fingerprint")
    live = commands.add_parser("live")
    live.add_argument("lima")
    live.add_argument("home")
    transit = commands.add_parser("transit")
    transit.add_argument("lima")
    transit.add_argument("home")
    router = commands.add_parser("router")
    router.add_argument("path", type=Path)
    router.add_argument("policy_zones")
    explain = commands.add_parser("explain")
    explain.add_argument("summary")
    args = parser.parse_args()
    try:
        if args.action == "live":
            report = live_report(args.lima, args.home)
        elif args.action == "transit":
            report = transit_report(args.lima, args.home)
        elif args.action == "router":
            values, _ = read_file(args.path)
            report = {"source": "router", "name": args.path.name, "criteriaVersion": 1,
                      **audit_firewall(values, json.loads(args.policy_zones))}
        elif args.action == "explain":
            report = model_priority(json.loads(args.summary))
        else:
            report = file_report(args.path, args.action, getattr(args, "fingerprint", None))
    except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.TimeoutExpired) as error:
        print(str(error), file=sys.stderr)
        return 1
    report["checkedAt"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
