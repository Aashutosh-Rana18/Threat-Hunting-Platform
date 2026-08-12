# Restore only the two non-executable audit markers owned by this run.
$ErrorActionPreference='Stop'
$journal=Join-Path $PSScriptRoot '..\..\.qa\thap-test-state\inert.json'
if (!(Test-Path -LiteralPath $journal)) {return}
$entry=Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json
if ($entry.name -cnotmatch '^thap-test-[a-f0-9]{8}$' -or !$entry.absent) {throw 'Invalid ownership journal'}
$name=$entry.name
if ($entry.kind -eq 'disabled') {
    $svc=Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($svc) {
        if ($svc.DisplayName -cne $entry.label -or $svc.StartMode -ne 'Disabled' -or
            $svc.State -ne 'Stopped' -or $svc.PathName -cne '\\.\NUL') {throw 'Service no longer matches test marker'}
        $status=Invoke-CimMethod -InputObject $svc -MethodName Delete
        if ($status.ReturnValue -ne 0) {throw 'Could not remove disabled test marker'}
        Start-Sleep -Milliseconds 400
    }
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) {throw 'Disabled test marker remains'}
} elseif ($entry.kind -eq 'empty') {
    $key=Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    if ($key.GetValueNames() -contains $name) {
        if ($key.GetValueKind($name) -ne 'None' -or $key.GetValue($name).Length -ne 0) {throw 'Registry marker changed'}
        Remove-ItemProperty -LiteralPath $key.PSPath -Name $name
    }
    if ((Get-Item -LiteralPath $key.PSPath).GetValueNames() -contains $name) {throw 'Registry marker remains'}
} else {throw 'Unknown marker'}
Remove-Item -LiteralPath $journal
