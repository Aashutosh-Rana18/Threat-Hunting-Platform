[CmdletBinding()]
param([ValidateSet('before','after')][string]$Stage='before')
$ErrorActionPreference='Stop'
Set-Location (Resolve-Path "$PSScriptRoot\..\..")
$private=Join-Path (Get-Location) '.qa\thap-test-state'
if (!(Test-Path $private)) {New-Item -ItemType Directory -Path $private | Out-Null}
$path=Join-Path $private "$Stage.json"
if ($Stage -eq "before" -and (Test-Path $path)) { throw "Keep the existing baseline" }
$state=[ordered]@{}
$state.elevated=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$state.profiles=@(Get-NetFirewallProfile | Sort-Object Name | Select-Object Name,Enabled,LogAllowed,LogBlocked,LogFileName,LogMaxSizeKilobytes)
$state.sysmon=@(Get-Service 'Sysmon*' | Select-Object Name,Status,StartType)
$state.channels=@(foreach ($log in @('Security','System','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-PowerShell/Operational')) {
    $channel=Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue
    [pscustomobject]@{Log=$log;Readable=[bool]$channel;Enabled=$channel.IsEnabled;Mode=$channel.LogMode;MaxBytes=$channel.MaximumSizeInBytes}
})
$key='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$state.scriptBlockPathExists=Test-Path $key
$state.scriptBlocks=(Get-ItemProperty -LiteralPath $key -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue).EnableScriptBlockLogging
$state.users=@(Get-LocalUser | Where-Object Name -like 'thap-test-*' | Select-Object -ExpandProperty Name)
$state.groups=@(Get-LocalGroup | Where-Object Name -like 'thap-test-*' | Select-Object -ExpandProperty Name)
$state.services=@(Get-Service 'thap-test-*' | Select-Object -ExpandProperty Name)
$state.tasks=@(Get-ScheduledTask | Where-Object TaskName -like 'thap-test-*' | Select-Object -ExpandProperty TaskName)
$state.rules=@(Get-NetFirewallRule | Where-Object { $_.Name -eq 'THAP-VM-18443' -or $_.Name -like 'thap-test-*' } | Select-Object -ExpandProperty Name)
$state.listeners=@(Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 18443 | Select-Object -ExpandProperty LocalPort)
if ($state.elevated) {
    $state.audit=@(& "$env:SystemRoot\System32\auditpol.exe" /get /category:* /r)
    if ($LASTEXITCODE) {throw 'Unable to read audit policy'}
}
$state | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path -Encoding UTF8
