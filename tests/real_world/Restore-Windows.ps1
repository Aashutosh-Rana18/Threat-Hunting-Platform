# No global configuration is changed by the default test. Restore only independently
# journaled test objects, never unrelated services, existing users, or matching wildcards.
$ErrorActionPreference='Stop'
$dir=Join-Path $PSScriptRoot '..\..\.qa\thap-test-state'
$before=Get-Content (Join-Path $dir 'before.json') -Raw | ConvertFrom-Json
& "$PSScriptRoot\Restore-TaskAudit.ps1"
& "$PSScriptRoot\Restore-InertObjects.ps1"
$journal=Join-Path $dir 'created.json'
if(Test-Path $journal) {
    $created=Get-Content $journal -Raw | ConvertFrom-Json
    if($created.name -cnotmatch '^thap-test-[a-f0-9]{8}$') {throw 'Unexpected test name'}
    if ($created.userSid -and $created.name -notin $before.users) {
        $user=Get-LocalUser -Name $created.name -ErrorAction SilentlyContinue
        if ($user -and $user.SID.Value -eq $created.userSid -and !$user.Enabled) {
            Remove-LocalUser -SID $user.SID
        }
    }
    if ($created.taskUri -and $created.name -notin $before.tasks) {
        $task=Get-ScheduledTask -TaskPath '\' -TaskName $created.name -ErrorAction SilentlyContinue
        if ($task -and $task.Description -eq $created.taskUri) {
            Unregister-ScheduledTask -TaskPath '\' -TaskName $created.name -Confirm:$false
        }
    }
}
& "$PSScriptRoot\Windows-Inventory.ps1" -Stage after
$after=Get-Content (Join-Path $dir 'after.json') -Raw | ConvertFrom-Json
$changed=@(foreach($item in $before.PSObject.Properties.Name){
    if((ConvertTo-Json -InputObject $before.$item -Depth 5 -Compress) -cne (ConvertTo-Json -InputObject $after.$item -Depth 5 -Compress)){$item}
})
[ordered]@{checkedAt=(Get-Date).ToUniversalTime().ToString('o'); elevated=$after.elevated; differences=$changed; checked=$before.PSObject.Properties.Name; ruleCount=@($after.rules).Count; listeners=@($after.listeners).Count} | ConvertTo-Json | Set-Content "$PSScriptRoot\evidence\windows-restore.json" -Encoding UTF8
if($changed.Count){throw 'Settings differ, inspect before and after without overwriting unrelated changes.'}
