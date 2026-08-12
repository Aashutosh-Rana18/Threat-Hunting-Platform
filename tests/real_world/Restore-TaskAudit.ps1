# Revert only our temporary Success setting, only if no other policy edits occurred.
$ErrorActionPreference='Stop'
$folder=Join-Path $PSScriptRoot '..\..\.qa\thap-test-state'
$record=Join-Path $folder 'task-audit.json'
if(Test-Path $record) {
    $snapshot=Get-Content "$folder\before.json" -Raw | ConvertFrom-Json
    $subcategory='{0CCE9227-69AE-11D9-BED3-505054503030}'
    $audit="$env:SystemRoot\System32\auditpol.exe"
    $initial=@($snapshot.audit | Where-Object { $_.Contains($subcategory) })
    $live=@(& $audit /get "/subcategory:$subcategory" /r |Where-Object { $_.Contains($subcategory) })
    if($initial.Count -ne 1 -or $live.Count -ne 1 -or $initial[0] -notmatch ',No Auditing,') {throw 'Unexpected audit baseline'}
    if($live[0] -eq $initial[0].Replace(',No Auditing,',',Success,')) {
        & $audit /set "/subcategory:$subcategory" /success:disable | Out-Null
        if ($LASTEXITCODE) {throw 'Unable to revert scoped task auditing'}
    }
    $restored=@(& $audit /get "/subcategory:$subcategory" /r |Where-Object { $_.Contains($subcategory) })
    if($restored.Count -ne 1 -or $restored[0] -ne $initial[0]) {throw 'Concurrent policy edit, inspect manually'}
    Remove-Item -LiteralPath $record
}
