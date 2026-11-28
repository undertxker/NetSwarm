"""Run the NetSwarm two-endpoint stand from the existing Lima VM on macOS."""

import argparse
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile


PROJECT = Path(__file__).resolve().parents[2]
WORKSPACE = PROJECT.parent.parent
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT))

from dashboard.agent_bridge import local_model


def lima(*arguments, **kwargs):
    executable = WORKSPACE / "work/lima-bin/bin/limactl"
    environment = {**os.environ, "LIMA_HOME": str(WORKSPACE / "work/lm")}
    return subprocess.run([str(executable), "shell", "--start", "--tty=false", "--workdir", "/tmp", "netswarm",
                           *arguments], check=True, env=environment, **kwargs)


def sync_project():
    bundle = io.BytesIO()
    sources = [PROJECT / "agents.py", PROJECT / "probe.py", HERE / "topology.clab.yml",
               HERE / "endpoint.py", HERE / "guest.py"]
    with tarfile.open(fileobj=bundle, mode="w") as archive:
        for file in sources:
            archive.add(file, arcname=str(file.relative_to(PROJECT)))
    lima("bash", "-lc", 'mkdir -p "$HOME/NetSwarm-AgentStand" && tar -xf - -C "$HOME/NetSwarm-AgentStand"',
         input=bundle.getvalue())


def guest(action, *arguments):
    result = lima("bash", "-lc", 'exec sudo python3 "$HOME/NetSwarm-AgentStand/lab/agent-stand/guest.py" "$@"',
                  "netswarm", action, *arguments, stdout=subprocess.PIPE)
    return json.loads(result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("up", "status", "run"))
    parser.add_argument("--report", type=Path)
    parser.add_argument("--view", type=Path, help="Сохранить интерактивный отчёт HTML")
    args = parser.parse_args()
    if args.view and args.action != "run":
        parser.error("HTML-отчёт создаётся только для прогона.")
    targets = [path.resolve() for path in (args.report, args.view) if path]
    if len(set(targets)) != len(targets) or any(path.exists() for path in targets):
        parser.error("Укажи новые имена для файлов отчёта.")
    if args.action == "up":
        sync_project()
    if args.action == "run":
        runtime = WORKSPACE / "work/agents-runtime"
        with local_model(runtime / "llama/llama-b12815/llama-server",
                         runtime / "qwen2.5-3b-instruct-q4_k_m.gguf") as model:
            report = guest("run", "--port", str(model.port))
        report["model"] = "Qwen2.5-3B-Instruct Q4_K_M"
    else:
        report = guest(args.action)
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.report:
        with args.report.open("x", encoding="utf-8") as output:
            output.write(rendered)
        print(str(args.report))
    if args.view:
        template = (HERE / "report.html").read_text(encoding="utf-8")
        with args.view.open("x", encoding="utf-8") as output:
            output.write(template.replace("__NETSWARM_REPORT__", rendered.replace("<", "\\u003c")))
        print(str(args.view))
    if not args.report and not args.view:
        print(rendered, end="")


if __name__ == "__main__":
    main()
