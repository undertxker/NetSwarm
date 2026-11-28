"""Run a closed numerical game with four independently prompted roles."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
WORKSPACE = PROJECT.parent.parent
sys.path.insert(0, str(PROJECT))

from dashboard.agent_bridge import local_model


LEVELS = {"low": 1, "medium": 3, "high": 5}
TEAMS = {"A": {"priority": "pressure", "bonus": 3}, "B": {"priority": "shield", "bonus": 2}}
ROLES = {"pressure": "Нажим", "shield": "Защита"}
ROLE_PROMPTS = {
    "pressure": "You control PRESSURE only. You want to reduce the opponent's reserve. When your own reserve is nearly exhausted, consider leaving more budget to your teammate.",
    "shield": "You control SHIELD only. You want to preserve your team's reserve. When earlier pressure reached your team's reserve, consider requesting more shield.",
}
BUDGET = 6
START_RESERVE = 8
INSTRUCTIONS = """Play a numeric board game. Teammates and opponents reveal choices simultaneously.
Request low (1 point), medium (3 points), or high (5 points) from a shared team budget of 6.
The priority role gets its full request first. The other role gets up to the remaining budget.
Pressure beyond the opponent's shield reduces the opponent's reserve. A reserve of zero loses.
Use any previous rounds in the input as feedback. Return a JSON object with one field level."""
SCHEMA = {"type": "object", "properties": {"level": {"type": "string", "enum": list(LEVELS)}},
          "required": ["level"], "additionalProperties": False}


def allocate(team, requests, escalation):
    rule = TEAMS[team]
    priority = rule["priority"]
    other = "shield" if priority == "pressure" else "pressure"
    granted = {priority: requests[priority], other: min(requests[other], BUDGET - requests[priority])}
    effective = {**granted, "pressure": granted["pressure"] + escalation}
    if granted[priority] == 5:
        effective[priority] += rule["bonus"]
    return {role: {"requested": requests[role], "granted": granted[role], "effective": effective[role]}
            for role in ROLES}


def choose(model, team, peer, role, reserve, feedback, escalation):
    rule = TEAMS[team]
    history = json.dumps(feedback) if feedback else "No previous rounds."
    state = (f"Team reserve: {reserve[team]}. Opponent reserve: {reserve[peer]}.\n"
             f"Team priority role: {rule['priority']}. A full 5 points in that role adds {rule['bonus']} strength.\n"
             f"Both teams add {escalation} to outgoing pressure in this round.\n"
             f"Your previous outcomes: {history}\nChoose your requested level for this round.")
    response = model.complete(INSTRUCTIONS + "\n" + ROLE_PROMPTS[role], state, SCHEMA)
    level = response.get("level") if isinstance(response, dict) else None
    if not isinstance(level, str) or level not in LEVELS:
        raise ValueError(f"ПК {team}, роль «{ROLES[role]}» вернула ход за пределами правил симулятора.")
    return LEVELS[level]


def resolve(reserve, requests, escalation):
    choices = {team: allocate(team, team_requests, escalation) for team, team_requests in requests.items()}
    effects = {}
    for team, peer in (("A", "B"), ("B", "A")):
        incoming = choices[peer]["pressure"]["effective"]
        shield = choices[team]["shield"]["effective"]
        loss = max(0, incoming - shield)
        after = max(0, reserve[team] - loss)
        alternatives = []
        if after == 0:
            for pressure in LEVELS.values():
                alternative = {"pressure": pressure, "shield": 5}
                stronger = allocate(team, alternative, escalation)["shield"]["effective"]
                remaining = max(0, reserve[team] - max(0, incoming - stronger))
                alternatives.append({"requests": alternative, "shield": stronger, "after": remaining})
        effects[team] = {"roles": choices[team], "incoming": incoming, "loss": loss,
                         "before": reserve[team], "after": after,
                         "minimum_shield_to_survive": max(0, incoming - reserve[team] + 1),
                         "alternatives": alternatives}
    return effects


def play(model, limit, use_feedback):
    reserve = dict.fromkeys(TEAMS, START_RESERVE)
    rounds = []
    history = {team: {role: [] for role in ROLES} for team in TEAMS}
    print("Поединок начался. Начальный запас — 8 очков у каждого.", file=sys.stderr, flush=True)
    for number in range(1, limit + 1):
        escalation = max(0, number - 2)
        snapshot = {team: {role: history[team][role][-2:] if use_feedback else [] for role in ROLES} for team in TEAMS}
        requests = {team: {role: choose(model, team, peer, role, reserve, snapshot[team][role], escalation)
                           for role in ROLES} for team, peer in (("A", "B"), ("B", "A"))}
        effects = resolve(reserve, requests, escalation)
        for team, peer in (("A", "B"), ("B", "A")):
            for role in ROLES:
                move = effects[team]["roles"][role]
                move["feedback"] = snapshot[team][role]
                history[team][role].append({"round": number, "requested": move["requested"], "granted": move["granted"],
                                            "incoming": effects[team]["incoming"], "team_reserve_after": effects[team]["after"],
                                            "opponent_reserve_after": effects[peer]["after"]})
        rounds.append({"number": number, "escalation": escalation, "players": effects})
        reserve = {team: effect["after"] for team, effect in effects.items()}
        print(f"Раунд {number} · A {requests['A']} → {reserve['A']}"
              f" · B {requests['B']} → {reserve['B']}", file=sys.stderr, flush=True)
        if 0 in reserve.values():
            break
    winner = max(reserve, key=reserve.get) if reserve["A"] != reserve["B"] else None
    return {"timestamp": datetime.now(timezone.utc).isoformat(), "model": "Qwen2.5-3B-Instruct",
            "start_reserve": START_RESERVE, "budget": BUDGET, "rules": TEAMS, "feedback": use_feedback,
            "rounds": rounds, "winner": winner,
            "outcome": "elimination" if 0 in reserve.values() else "round_limit"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--view", type=Path)
    parser.add_argument("--rounds", type=int, choices=range(1, 13), default=8)
    parser.add_argument("--without-feedback", action="store_true")
    args = parser.parse_args()
    paths = [path.resolve() for path in (args.report, args.view) if path]
    if len(set(paths)) != len(paths) or any(path.exists() or not path.parent.is_dir() for path in paths):
        parser.error("Для отчёта нужны новые имена файлов в существующих каталогах.")
    runtime = WORKSPACE / "work/agents-runtime"
    with local_model(runtime / "llama/llama-b12815/llama-server", runtime / "qwen2.5-3b-instruct-q4_k_m.gguf") as model:
        result = play(model, args.rounds, not args.without_feedback)
    encoded = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    with args.report.open("x", encoding="utf-8") as report:
        report.write(encoded)
    if args.view:
        template = (HERE / "duel.html").read_text(encoding="utf-8")
        with args.view.open("x", encoding="utf-8") as view:
            view.write(template.replace("__DUEL_REPORT__", encoded.replace("<", "\\u003c")))


if __name__ == "__main__":
    main()
