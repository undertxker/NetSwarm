"""Review declarative OpenWrt firewall settings without executing UCI or nftables."""

from dataclasses import dataclass, field
import re
import shlex


ZONE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,31}\Z")
DENY = {"DROP", "REJECT"}
POLICIES = DENY | {"ACCEPT"}
SUPPORTED = {"defaults", "zone", "forwarding", "rule", "redirect"}


@dataclass
class Section:
    kind: str
    line: int
    values: dict = field(default_factory=dict)

    def entries(self, key):
        return self.values.get(key, [])

    def value(self, key, default=""):
        entries = self.entries(key)
        if len(entries) > 1:
            raise ValueError(f"Строка {self.line}. Поле {key} должно иметь одно значение.")
        return entries[0] if entries else default

    @property
    def enabled(self):
        value = self.value("enabled", "1").lower()
        if value not in {"0", "false", "no", "off", "1", "true", "yes", "on"}:
            raise ValueError(f"Строка {self.line}. Не удалось определить состояние enabled.")
        return value in {"1", "true", "yes", "on"}


def parse_firewall(source):
    sections = []
    for line, text in enumerate(source.decode("utf-8-sig").splitlines(), 1):
        try:
            tokens = shlex.split(text, comments=True)
        except ValueError as error:
            raise ValueError(f"Строка {line}. Не удалось разобрать синтаксис UCI.") from error
        if not tokens or tokens == ["package", "firewall"]:
            continue
        directive, *parts = tokens
        if directive == "config" and 1 <= len(parts) <= 2:
            sections.append(Section(parts[0], line))
            if len(sections) > 2000:
                raise ValueError("Файл содержит слишком много секций UCI.")
        elif directive in {"option", "list"} and len(parts) == 2 and sections:
            key, value = parts
            values = sections[-1].values
            if directive == "option" and key in values:
                raise ValueError(f"Строка {line}. Повторено поле {key}.")
            values.setdefault(key, []).append(value)
        else:
            raise ValueError(f"Строка {line}. Ожидается файл настроек firewall в формате UCI.")
    return [item for item in sections if item.enabled]


def validate_zones(profile):
    fields = ("external", "protected", "isolated")
    if not isinstance(profile, dict) or set(profile) != set(fields):
        raise ValueError("Не заданы группы зон локальной политики.")
    zones = []
    for key in fields:
        group = profile[key]
        if (not isinstance(group, list) or len(group) > 8 or (not group and key != "isolated") or
                any(not isinstance(name, str) or not ZONE.fullmatch(name) for name in group)):
            raise ValueError("Укажи до восьми имён зон в каждой группе. Внешняя и защищаемая группы обязательны.")
        zones.extend(group)
    if len(set(zones)) != len(zones):
        raise ValueError("Имя зоны должно встречаться в политике только один раз.")


def label(section):
    return f"{section.kind} · строка {section.line}"


def policy(section, key, fallback=""):
    value = section.value(key, fallback).upper()
    return value if value in POLICIES else ""


def targets(value, zone):
    return value in ("*", zone)


def port_rules(section):
    entries = section.entries("dest_port")
    return " ".join(entries) if entries else "Порты не заданы"


def audit_firewall(data, profile):
    validate_zones(profile)
    sections = parse_firewall(data)
    defaults = [item for item in sections if item.kind == "defaults"]
    zones = {}
    for item in sections:
        if item.kind != "zone":
            continue
        name = item.value("name")
        if not ZONE.fullmatch(name) or name in zones:
            raise ValueError(f"Строка {item.line}. У зоны должно быть уникальное имя.")
        zones[name] = item
    if len(defaults) > 1 or not zones:
        raise ValueError("Ожидается набор уникальных зон и не более одной секции defaults.")
    base = defaults[0] if defaults else Section("defaults", 0)
    inbound, forward = policy(base, "input"), policy(base, "forward")
    external, protected, isolated = (profile[key] for key in ("external", "protected", "isolated"))
    untrusted = external + isolated
    missing = [name for name in untrusted + protected if name not in zones]
    custom = [item for item in sections if item.kind not in SUPPORTED]
    forwardings = [item for item in sections if item.kind == "forwarding"]
    allows = [item for item in sections if item.kind == "rule" and item.value("target").upper() == "ACCEPT"]
    redirects = [item for item in sections if item.kind == "redirect" and item.value("target", "DNAT").upper() == "DNAT"]
    findings, checks = [], []

    def check(rule, title, expected, actual, status, evidence, advice=""):
        checks.append(dict(id=rule, title=title, expected=expected, actual=actual, status=status, evidence=evidence))
        if status == "attention":
            findings.append(dict(node="OpenWrt", rule=rule, title=title, evidence=actual, advice=advice, level="warning"))

    check("router_zones", "Зоны политики", "Все зоны, указанные в профиле, имеют секции zone.",
          "Отсутствуют в файле — " + ", ".join(missing) if missing else "Найдены все зоны профиля",
          "unknown" if missing else "pass", "Секции zone в выгрузке UCI")
    for direction, name, value in (("input", "Вход к роутеру", inbound), ("forward", "Межзонная пересылка", forward)):
        status = "pass" if value in DENY else "attention" if value == "ACCEPT" else "unknown"
        check("router_default_" + direction, name + " по умолчанию", "В defaults задан DROP или REJECT.",
              value or "Значение явно не задано", status, label(base) if defaults else "Секция defaults отсутствует",
              "Сначала проверь исключения для штатного управления и маршрутизации, затем пересмотри политику по умолчанию.")

    wan_inputs = [(name, policy(zones[name], "input", inbound) if name in zones else "") for name in external]
    wan_status = "attention" if any(value == "ACCEPT" for _, value in wan_inputs) else (
        "pass" if all(value in DENY for _, value in wan_inputs) else "unknown")
    check("router_wan_input", "Вход к роутеру из внешних зон", "Внешние зоны используют DROP или REJECT для input.",
          " · ".join(f"{name} — {value or 'нет данных'}" for name, value in wan_inputs),
          wan_status, "Настройки input зон с учётом defaults", "Оставь явные исключения для нужных служб и пересмотри общий вход.")

    input_rules = [item for item in allows if not item.value("dest") and any(targets(item.value("src"), name) for name in external)]
    check("router_wan_allow", "Исключения для входа снаружи", "К каждому разрешению к роутеру привязано назначение службы.",
          f"Разрешений в UCI: {len(input_rules)}", "attention" if input_rules else "unknown" if custom or missing else "pass",
          "Правила rule ACCEPT из внешних зон к самому роутеру", "Сверь необходимость правил. Служебный ICMP и DHCP могут быть штатными исключениями.")

    publications = [item for item in redirects if any(targets(item.value("src"), name) for name in external)]
    check("router_dnat", "Входящие публикации DNAT", "Каждая публикация из внешней зоны согласована и задокументирована.",
          f"Публикаций в UCI: {len(publications)}", "attention" if publications else "unknown" if custom or missing else "pass",
          "Активные секции redirect с target DNAT", "Сверь назначение, срок и область доступа каждой публикации.")

    paths, path_rules = [], {}
    for source in untrusted:
        for destination in protected:
            if source not in zones or destination not in zones:
                status, actual = "unknown", "Одна из зон отсутствует в файле"
            else:
                matches = [item for item in forwardings + allows
                           if targets(item.value("src"), source) and targets(item.value("dest"), destination)]
                matches.extend(item for item in redirects
                               if targets(item.value("src"), source) and targets(item.value("dest"), destination))
                unscoped_redirects = any(targets(item.value("src"), source) and not item.value("dest") for item in redirects)
                if matches:
                    path_rules.update((item.line, item) for item in matches)
                    status = "attention"
                    actual = "Найдены разрешающие записи — " + ", ".join(label(item) for item in matches[:12])
                    if len(matches) > 12:
                        actual += f" и ещё {len(matches) - 12}"
                elif forward == "ACCEPT":
                    status, actual = "attention", "Политика forward по умолчанию разрешающая"
                elif forward not in DENY or custom or unscoped_redirects:
                    status, actual = "unknown", "Для вывода нужны полная политика forward и состояние firewall4"
                else:
                    status, actual = "pass", "В разобранных секциях явных разрешений не найдено, forward задан DROP или REJECT"
            paths.append(dict(source=source, destination=destination, status=status, actual=actual))
    path_statuses = {item["status"] for item in paths}
    isolation = "attention" if "attention" in path_statuses else "unknown" if "unknown" in path_statuses else "pass"
    check("router_isolation", "Защищаемые сегменты", "Нет разрешений из внешних и изолированных зон в защищаемые.",
          f"Проверено направлений из профиля: {len(paths)}", isolation, "Матрица направлений в пределах разобранных UCI-секций",
          "Сверь направления в матрице и назначение исключений. Для вывода о доступности проверь действующий набор правил.")

    check("router_runtime", "Действующая политика IPv4 и IPv6", "Работающие правила и интерфейсы соответствуют профилю для обоих семейств IP.",
          f"Дополнительных секций вне разбора: {len(custom)}. Снимка работающих правил нет.", "unknown",
          "Файл UCI. Внешние включения, состояние интерфейсов и отдельные правила nftables требуют проверки на маршрутизаторе.")

    listed = {item.line: item for item in input_rules + publications}
    listed.update(path_rules)
    exceptions = []
    for _, item in sorted(listed.items()):
        ports = (" ".join(item.entries("src_dport")) or "Порты не заданы") if item.kind == "redirect" else port_rules(item)
        destination = item.value("dest") or ("Зона не указана" if item.kind == "redirect" else "Сам роутер")
        exceptions.append(dict(name=item.value("name"), source=item.value("src"), destination=destination,
                               ports=ports, family=item.value("family") or "Не ограничено в секции",
                               protocol=" ".join(item.entries("proto")) or "Протокол не задан явно",
                               sourceIPs=" ".join(item.entries("src_ip")),
                               evidence=label(item)))
    return dict(count=len(zones), checks=checks, findings=findings, paths=paths, exceptions=exceptions,
                policyZones=profile)
