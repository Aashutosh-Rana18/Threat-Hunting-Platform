# Temporary audit checks. Never start a test task or service or write any startup command.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^thap-test-[a-f0-9]{8}$')][string]$Name,
      [Parameter(Mandatory)][string]$Python)
$ErrorActionPreference='Stop'
trap {
    [ordered]@{line=$_.InvocationInfo.ScriptLineNumber;errorType=$_.Exception.GetType().Name;message=$_.Exception.Message} | ConvertTo-Json | Set-Content (Join-Path $PSScriptRoot '..\..\.qa\thap-test-state\problem.json')
    exit 1
}
$root=(Resolve-Path "$PSScriptRoot\..\..").Path
Set-Location $root
$private=Join-Path $root '.qa\thap-test-state'
$dir=Join-Path $private $Name
$before=Get-Content "$private\before.json" -Raw | ConvertFrom-Json
if(!$before.elevated -or $Name -in $before.users -or $Name -in $before.tasks) {throw 'No clean elevated baseline'}
if(!(Test-Path "$PSScriptRoot\Restore-Windows.ps1")) {throw 'Rollback unavailable'}
if((Get-Item $Python).Name -ne 'python.exe'){throw 'Unexpected interpreter'}
$created=[ordered]@{name=$Name;userSid=$null;taskUri=$null}
$proof=[ordered]@{}
$watch=$null
if (!(Test-Path "$PSScriptRoot\Restore-InertObjects.ps1")) {throw 'Missing marker recovery script'}
if (Test-Path "$private\inert.json") {throw 'Resolve prior journal first'}
# Recheck the original baseline and save the current inventory before changes.
& "$PSScriptRoot\Windows-Inventory.ps1" -Stage after
Copy-Item -LiteralPath "$private\after.json" -Destination "$dir\before.json"
$liveBaseline=Get-Content "$dir\before.json" -Raw |ConvertFrom-Json
foreach ($field in $before.PSObject.Properties.Name) {
    if ((ConvertTo-Json -InputObject $liveBaseline.$field -Depth 5 -Compress) -cne
        (ConvertTo-Json -InputObject $before.$field -Depth 5 -Compress)) {throw "Baseline differs on $field"}
}
try {
    $watch=Start-Process -FilePath $Python -ArgumentList @('-I','-B','tests\real_world\native_watch.py') -PassThru -WorkingDirectory $root -WindowStyle Hidden -RedirectStandardError "$dir\watch.log"
    $timer=[Diagnostics.Stopwatch]::StartNew()
    while($timer.Elapsed.TotalSeconds -lt 140 -and !$watch.HasExited) {
        if(Test-Path "$dir\account-request" -PathType Leaf) {
            if(!$proof.Contains('D08')) {
                $account=$null
                try {
                    if(Get-LocalUser -Name $Name -ErrorAction SilentlyContinue) {throw 'Name collision'}
                    $random=New-Object byte[] 36
                    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
                    $secret=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!2aB') -AsPlainText -Force
                    $account=New-LocalUser -Name $Name -Disabled -Password $secret -Description "THAP temporary disabled audit object"
                    $created.userSid=$account.SID.Value
                    $created | ConvertTo-Json | Set-Content "$private\created.json"
                    $proof.D08='created disabled'
                } catch { $proof.D08=$_.Exception.GetType().Name }
                finally {
                    if($account -and !$account.Enabled) {Remove-LocalUser -SID $account.SID}
                    if($secret){$secret.Dispose()}
                }
                $proof.userAbsent=!(Get-LocalUser -Name $Name -ErrorAction SilentlyContinue)
                $proof | ConvertTo-Json | Set-Content "$dir\actions.json"
            }
        }
        if((Test-Path "$dir\task-request" -PathType Leaf) -and !$proof.Contains('D10')) {
            $task=$null
            try {
                if(Get-ScheduledTask -TaskName $Name -TaskPath '\' -ErrorAction SilentlyContinue) {throw 'Name collision'}
                $subcategory='{0CCE9227-69AE-11D9-BED3-505054503030}'
                $audit="$env:SystemRoot\System32\auditpol.exe"
                $initial=@($before.audit | Where-Object { $_.Contains($subcategory) })
                $live=@(& $audit /get "/subcategory:$subcategory" /r |Where-Object { $_.Contains($subcategory) })
                if($initial.Count -ne 1 -or $live.Count -ne 1 -or $initial[0] -ne $live[0]) {throw 'Audit baseline changed'}
                if($initial[0] -match ',No Auditing,') {
                    @{name=$Name;subcategory=$subcategory} |ConvertTo-Json |Set-Content "$private\task-audit.json"
                    & $audit /set "/subcategory:$subcategory" /success:enable | Out-Null
                    if ($LASTEXITCODE) {throw 'Task auditing unavailable'}
                    $proof.temporaryTaskAudit=$true
                }
                $created.taskUri="$Name-$([guid]::NewGuid().ToString('N'))"
                $created | ConvertTo-Json | Set-Content "$private\created.json"
                # On-demand only, no trigger, no elevation or credentials, never started.
                $action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument ('/d /c echo THAP audit > "' + $dir + '\' + $Name + '.log"')
                $principal=New-ScheduledTaskPrincipal -UserId 'S-1-5-19' -LogonType ServiceAccount -RunLevel Limited
                $task=Register-ScheduledTask -TaskName $Name -TaskPath '\' -Action $action -Principal $principal -Description $created.taskUri
                $proof.D10='created on demand'
            } catch { $proof.D10=$_.Exception.GetType().Name }
            finally {
                & "$PSScriptRoot\Restore-TaskAudit.ps1"
                if($task -and $task.Description -eq $created.taskUri){Unregister-ScheduledTask -InputObject $task -Confirm:$false}
            }
            $proof.taskAbsent=!(Get-ScheduledTask -TaskPath '\' -TaskName $Name -ErrorAction SilentlyContinue)
            $proof | ConvertTo-Json | Set-Content "$dir\actions.json"
        }
        if((Test-Path "$dir\empty-request") -and !$proof.Contains('D11')) {
            # Empty REG_NONE has neither a command nor executable content.
            $key=Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
            if ($key.GetValueNames() -contains $Name) {throw 'Name collision'}
            @{name=$Name;kind='empty';absent=$true}|ConvertTo-Json|Set-Content "$private\inert.json"
            try {
                New-ItemProperty -LiteralPath $key.PSPath -Name $Name -PropertyType None -Value ([byte[]]@()) | Out-Null
                $observed=Get-Item -LiteralPath $key.PSPath
                if ($observed.GetValueNames() -notcontains $Name -or $observed.GetValueKind($Name) -ne 'None') {
                    throw 'Empty marker was not readable'
                }
                $proof.D11='empty REG_NONE marker'
                # Allow a full ordinary registry snapshot interval before cleanup.
                Start-Sleep -Seconds 4
            } finally {
                & "$PSScriptRoot\Restore-InertObjects.ps1"
            }
            $proof.markerAbsent=$true
            $proof | ConvertTo-Json | Set-Content "$dir\actions.json"
        }
        if((Test-Path "$dir\disabled-request") -and !$proof.Contains('D12')) {
            if (Get-Service -Name $Name -ErrorAction SilentlyContinue) {throw 'Name collision'}
            $label="$Name-$([guid]::NewGuid().ToString('N'))"
            @{name=$Name;kind='disabled';absent=$true;label=$label}|ConvertTo-Json|Set-Content "$private\inert.json"
            try {
                # No binary, no command, no trigger. NUL is the null device.
                $marker=New-Service -Name $Name -DisplayName $label -BinaryPathName '\\.\NUL' -StartupType Disabled
                $marker.Dispose()
                $proof.displayName=$label
                $proof.D12='disabled, null device, never started'
            } finally {
                & "$PSScriptRoot\Restore-InertObjects.ps1"
            }
            $proof.serviceAbsent=$true
            $proof | ConvertTo-Json | Set-Content "$dir\actions.json"
        }
        if(Test-Path "$dir\stop") {break}
        Start-Sleep -Milliseconds 200
    }
} finally {
    if($watch -and !$watch.HasExited){$null=$watch.WaitForExit(5000)}
    & "$PSScriptRoot\Restore-Windows.ps1"
}
