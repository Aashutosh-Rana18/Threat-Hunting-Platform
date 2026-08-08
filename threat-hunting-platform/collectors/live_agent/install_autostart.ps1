<#
.SYNOPSIS
    Registers the THAP agent(s) as a Windows Scheduled Task that starts
    automatically at logon, running hidden (no console window), so you never
    have to manually run `python psutil_agent.py` / `python sysmon_agent.py`
    again after a reboot.

    This does NOT give the website a way to launch the process for the first
    time -- that's not something any web app can do to a remote machine. What
    it gives you is: the agent is always quietly running in the background
    from the moment you log in, and the dashboard's Start/Stop button then
    controls whether it's actively collecting (see /api/events/control).

.PARAMETER Agent
    "psutil" (default, no extra install needed) or "sysmon" (requires Sysmon
    already installed and this script run as Administrator).

.EXAMPLE
    # From an elevated PowerShell prompt, in collectors\live_agent:
    $env:THAP_INGEST_KEY = "<your COLLECTOR_INGEST_KEY>"
    .\install_autostart.ps1 -Agent psutil

.EXAMPLE
    $env:THAP_INGEST_KEY = "<your COLLECTOR_INGEST_KEY>"
    .\install_autostart.ps1 -Agent sysmon
#>
param(
    [ValidateSet("psutil", "sysmon")]
    [string]$Agent = "psutil"
)

$ErrorActionPreference = "Stop"

if (-not $env:THAP_INGEST_KEY) {
    throw "Set `$env:THAP_INGEST_KEY (same value as COLLECTOR_INGEST_KEY in your .env) before running this script."
}
if (-not $env:THAP_API_URL) { $env:THAP_API_URL = "http://localhost:8000" }

$scriptDir = $PSScriptRoot
$pythonExe = (Get-Command python).Source
$scriptFile = if ($Agent -eq "sysmon") { "sysmon_agent.py" } else { "psutil_agent.py" }
$taskName = "THAP-Agent-$Agent"

if ($Agent -eq "sysmon") {
    $currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal($currentIdentity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        throw "The sysmon agent needs to read the Windows Event Log -- re-run this script from an Administrator PowerShell prompt."
    }
}

# Wraps the actual agent invocation so env vars persist across reboots without
# storing them in plaintext anywhere the Task Scheduler UI would display them.
$launcher = Join-Path $scriptDir "_run_$Agent.ps1"
@"
`$env:THAP_API_URL = "$env:THAP_API_URL"
`$env:THAP_INGEST_KEY = "$env:THAP_INGEST_KEY"
Set-Location "$scriptDir"
& "$pythonExe" "$scriptFile" *>> "$scriptDir\agent-$Agent.log"
"@ | Set-Content -Path $launcher -Encoding UTF8

$action = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$launcher`""
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
$runLevel = if ($Agent -eq "sysmon") { "Highest" } else { "Limited" }
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel $runLevel

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null

Write-Host "Registered scheduled task '$taskName' -- it will auto-start at your next logon."
Write-Host "To start it right now without logging out/in: Start-ScheduledTask -TaskName '$taskName'"
Write-Host "Logs: $scriptDir\agent-$Agent.log"
Write-Host "To remove it later: Unregister-ScheduledTask -TaskName '$taskName' -Confirm:`$false"
