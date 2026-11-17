# Registers the hourly off-site backup pull as a Windows scheduled task.
# Run once, from this directory: powershell -ExecutionPolicy Bypass -File install-backup-task.ps1
# Re-running replaces the existing task. Remove with:
#   Unregister-ScheduledTask -TaskName 'hejje server backup' -Confirm:$false
#
# The work happens in WSL (see pull-backups.sh) because that is where the ssh
# key and the VPS whitelist live. conhost --headless keeps wsl.exe from
# flashing a console window onto the desktop every hour; the run is logged to
# "D:\Server Backup\hejje\pull.log" either way.

$ErrorActionPreference = 'Stop'

$taskName = 'hejje server backup'
$distro   = 'Ubuntu-22.04'
$script   = '/mnt/d/Projects/hejje/server/deploy/pull-backups.sh'

$action = New-ScheduledTaskAction `
  -Execute "$env:SystemRoot\System32\conhost.exe" `
  -Argument "--headless $env:SystemRoot\System32\wsl.exe -d $distro -e bash $script"

# A -Once trigger whose start time has already passed still repeats forward
# from it, so this lands on :05 past every hour.
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).Date.AddMinutes(5) `
  -RepetitionInterval (New-TimeSpan -Hours 1)

$settings = New-ScheduledTaskSettingsSet `
  -StartWhenAvailable `
  -AllowStartIfOnBatteries `
  -DontStopIfGoingOnBatteries `
  -MultipleInstances IgnoreNew `
  -ExecutionTimeLimit (New-TimeSpan -Hours 1)

# Interactive: the task runs as this user when they are logged on. Running it
# logged-out would mean either storing the account password or S4U, and WSL
# wants a real user session anyway.
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
  -Settings $settings -Principal $principal -Force `
  -Description 'Pulls a WAL-safe snapshot of every hejje sqlite db from the VPS to D:\Server Backup, hourly.' | Out-Null

Write-Host "registered '$taskName'"
(Get-ScheduledTask -TaskName $taskName).Triggers | Format-List StartBoundary, Repetition
