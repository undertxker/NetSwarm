"""Run the NetSwarm Windows demo through the current user's Task Scheduler."""

import os
from pathlib import Path
import socket
import subprocess
import sys


DEMO_TASK = "NetSwarm-DemoHttp"
AGENT_TASK = "NetSwarm-Upkeep"
DESCRIPTION = "NetSwarm endpoint test"

CONTEXT = r"""
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$taskPath = '\'
function Get-NetSwarmTask($name) {
    $task = Get-ScheduledTask -TaskPath $taskPath -TaskName $name -ErrorAction SilentlyContinue
    if ($null -eq $task) { return }
    if ($task.Description -ne $env:NETSWARM_DESCRIPTION -or
        $task.Principal.UserId -notin @($identity.Name, $identity.User.Value)) {
        throw ('Task belongs to another installation or account: ' + $name)
    }
    $task
}
"""

INSTALL = CONTEXT + r"""
foreach ($name in @($env:NETSWARM_DEMO, $env:NETSWARM_AGENT)) {
    if (Get-ScheduledTask -TaskPath $taskPath -TaskName $name -ErrorAction SilentlyContinue) {
        throw ('Task already exists: ' + $name)
    }
}
$user = $identity.Name
$principal = New-ScheduledTaskPrincipal -UserId $identity.User.Value -LogonType Interactive -RunLevel Limited
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$common = @{
    ExecutionTimeLimit = [TimeSpan]::Zero
    MultipleInstances = 'IgnoreNew'
    AllowStartIfOnBatteries = $true
    DontStopIfGoingOnBatteries = $true
}
$demoSettings = New-ScheduledTaskSettingsSet @common
$agentSettings = New-ScheduledTaskSettingsSet @common -RestartCount 3 -RestartInterval ([TimeSpan]::FromMinutes(1))
$registered = @()
try {
    foreach ($entry in @(
        @{Name = $env:NETSWARM_DEMO; Arguments = $env:NETSWARM_DEMO_ARGS; Settings = $demoSettings},
        @{Name = $env:NETSWARM_AGENT; Arguments = $env:NETSWARM_AGENT_ARGS; Settings = $agentSettings}
    )) {
        $action = New-ScheduledTaskAction -Execute $env:NETSWARM_PY -Argument $entry.Arguments -WorkingDirectory $env:NETSWARM_HOME
        Register-ScheduledTask -TaskName $entry.Name -TaskPath $taskPath -Description $env:NETSWARM_DESCRIPTION `
            -Principal $principal -Trigger $trigger -Action $action -Settings $entry.Settings | Out-Null
        $registered += $entry.Name
    }
    foreach ($name in $registered) { Start-ScheduledTask -TaskName $name -TaskPath $taskPath }
} catch {
    [array]::Reverse($registered)
    foreach ($name in $registered) {
        Stop-ScheduledTask -TaskName $name -TaskPath $taskPath -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $name -TaskPath $taskPath -Confirm:$false -ErrorAction SilentlyContinue
    }
    throw
}
"""

RESTART = CONTEXT + r"""
$task = Get-NetSwarmTask $env:NETSWARM_DEMO
if ($null -eq $task) { throw 'NetSwarm demo task was not installed.' }
if ($task.State -in @('Running', 'Queued')) {
    Stop-ScheduledTask -InputObject $task
    $wait = [Diagnostics.Stopwatch]::StartNew()
    do {
        Start-Sleep -Milliseconds 200
        $task = Get-NetSwarmTask $env:NETSWARM_DEMO
    } while ($task.State -in @('Running', 'Queued') -and $wait.ElapsedMilliseconds -lt 2500)
}
if ($task.State -ne 'Ready') { throw ('Demo task is not ready: ' + $task.State) }
Start-ScheduledTask -InputObject $task
"""

STOP = CONTEXT + r"""
$task = Get-NetSwarmTask $env:NETSWARM_DEMO
if ($null -eq $task) { throw 'NetSwarm demo task was not installed.' }
if ($task.State -in @('Running', 'Queued')) { Stop-ScheduledTask -InputObject $task }
"""

REMOVE = CONTEXT + r"""
$agent = Get-NetSwarmTask $env:NETSWARM_AGENT
$demo = Get-NetSwarmTask $env:NETSWARM_DEMO
foreach ($task in @($agent, $demo)) {
    if ($null -ne $task) {
        if ($task.State -in @('Running', 'Queued')) { Stop-ScheduledTask -InputObject $task }
        Unregister-ScheduledTask -InputObject $task -Confirm:$false
    }
}
"""


def run(script, fields=None, timeout=15):
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    shell = root / "System32/WindowsPowerShell/v1.0/powershell.exe"
    encoding = "$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false);\n"
    environment = {**os.environ, "NETSWARM_DEMO": DEMO_TASK, "NETSWARM_AGENT": AGENT_TASK,
                   "NETSWARM_DESCRIPTION": DESCRIPTION, **(fields or {})}
    return subprocess.run([str(shell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", encoding + script],
                          env=environment, capture_output=True, encoding="utf-8", errors="replace", check=True,
                          timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def installation_fields(folder, executable, state, bind, port, analysis=()):
    scheduled_python = executable.with_name("pythonw.exe")
    if not scheduled_python.is_file():
        scheduled_python = executable
    demo = ["-B", str(folder / "probe.py"), "serve", "--bind", bind, "--port", str(port)]
    agent = ["-B", str(folder / "upkeep.py"), "run", "--state-dir", str(state), "--port", str(port),
             "--restart-windows-demo", *analysis]
    return {"NETSWARM_HOME": str(folder), "NETSWARM_PY": str(scheduled_python),
            "NETSWARM_DEMO_ARGS": subprocess.list2cmdline(demo), "NETSWARM_AGENT_ARGS": subprocess.list2cmdline(agent)}


def install(folder, state, bind, port, analysis):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as check:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            check.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        check.bind((bind, port))
    run(INSTALL, installation_fields(folder, Path(sys.executable), state, bind, port, analysis), timeout=35)
