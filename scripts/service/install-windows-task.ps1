# zeroday 24/7 on Windows: register a Task Scheduler job that starts the
# scheduler daemon at logon. Run from the repo folder:
#   powershell -ExecutionPolicy Bypass -File scripts\service\install-windows-task.ps1
$repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$exe = Join-Path $repo ".venv\Scripts\zeroday.exe"
if (-not (Test-Path $exe)) { Write-Host "[!] $exe not found - run install.ps1 first"; exit 1 }
$action = New-ScheduledTaskAction -Execute $exe -Argument "daemon start" -WorkingDirectory $repo
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "zeroday-daemon" -Action $action -Trigger $trigger `
  -Settings $settings -Description "zeroday autonomous pentest agent - 24/7 scheduled hunts" -Force
Write-Host "[+] Task 'zeroday-daemon' registered. Start now: Start-ScheduledTask zeroday-daemon"
Write-Host "    Check: $exe daemon status"
