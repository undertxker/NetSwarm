# NetSwarm на Windows

Предварительная сборка рассчитана на первый прогон на Windows 10 или 11. Она запускает агент и отдельный тестовый HTTP-сервис через Планировщик заданий под текущей учётной записью. При следующем входе в эту учётную запись обе задачи запускаются автоматически. Агент восстанавливает тестовую задачу `NetSwarm-DemoHttp` после трёх подряд неудачных проверок и подтверждает результат по ответу `/health`. Для этого прогона используется режим правил. [Планировщик заданий Windows](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/register-scheduledtask)

## Установка на первый ПК

Скопируй `NetSwarm-Agent-Windows-preview.1.zip` в папку загрузок. Открой PowerShell от имени пользователя, под которым должен работать агент. Для команд нужен [Python для Windows](https://www.python.org/downloads/windows/) версии 3.9 или новее. Если команда `py` отсутствует, проверь `python --version` и используй `python` вместо `py -3`.

```powershell
$agent = Join-Path $env:LOCALAPPDATA 'NetSwarm\Agent'
Expand-Archive -LiteralPath "$HOME\Downloads\NetSwarm-Agent-Windows-preview.1.zip" -DestinationPath $agent
Set-Location $agent
py -3 upkeep.py windows-install --lan
py -3 upkeep.py status
```

`--lan` включает приём запросов к тестовому сервису на TCP-порту 18080 из сети. Для полностью локального прогона запусти установку без `--lan`. Оставь файлы в этом каталоге до удаления задач. Если в системе уже есть задачи с этими именами, установка сообщит об этом. Диагностику запуска можно посмотреть командой `Get-ScheduledTaskInfo -TaskName NetSwarm-Upkeep`.

## Независимая проверка с Mac

Узнай IPv4 проводного адаптера Windows командой `ipconfig`. С Mac в той же тестовой сети подставь этот адрес в команду `curl -fsS --max-time 2 http://IP_ПК:18080/health`. Успешный ответ содержит `netswarm-ok`.

Если на самом ПК сервис отвечает, а запрос с Mac блокируется брандмауэром, можно разрешить тестовый порт только для IPv4 Mac в частной сети. Для этого в PowerShell с правами администратора укажи адрес Mac:

```powershell
$macIp = Read-Host 'IPv4 Mac в тестовой сети'
New-NetFirewallRule -Name 'NetSwarm-Demo-Mac' -DisplayName 'NetSwarm HTTP test from Mac' `
  -Profile Private -Direction Inbound -Action Allow -Protocol TCP -LocalPort 18080 -RemoteAddress $macIp
```

Установщик задачи агента сам брандмауэр не меняет. [Параметры правила Windows Firewall](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule)

## Проверка отказа

1. На Windows в папке агента выполни `py -3 upkeep.py windows-demo-stop`. Запросы с Mac должны на время перестать проходить. После восстановления `py -3 upkeep.py status` покажет `recovery.state` со значением `recovered`.
2. Отдельно отключи кабель Windows-ПК и подключи его обратно. Пока кабель отключён, Mac потеряет доступ к сервису. На ПК проверка через `127.0.0.1` должна продолжаться. По журналу можно проверить, что перезапуска службы во время обрыва не было.
3. Открой снимок `%LOCALAPPDATA%\NetSwarm\Upkeep\status.json` в **ИИ-агенты → Состояние агента** на Mac. При переносе нескольких файлов дай им разные имена. Сохранённый снимок показывает состояние на время записи. Журнал действий находится рядом в `events.jsonl`.

Для отдельного теста с ИИ можно установить те же задачи с `--mode single --model ИМЯ_МОДЕЛИ --model-port ПОРТ`, когда модель уже работает локально на ПК. При недоступности модели агент продолжает проверки по правилам.

## Удаление тестовых задач

В каталоге агента выполни `py -3 upkeep.py windows-remove`. Команда удаляет две задачи текущего пользователя и сохраняет журналы. Если для теста добавлялось правило брандмауэра, его можно удалить в PowerShell с правами администратора командой `Remove-NetFirewallRule -Name 'NetSwarm-Demo-Mac'`.
