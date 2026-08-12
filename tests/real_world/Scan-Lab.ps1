# Requires local aquasec/trivy and the vulnerability database in .qa/v3scan/db.
# No engine socket is mounted and the scanner has no network access.
param([ValidateSet('postgres','redis','mailpit','backend','worker','frontend')]
      [string[]]$Services=@('postgres','redis','mailpit','backend','worker','frontend'))
$ErrorActionPreference='Stop'
Set-Location -LiteralPath (Resolve-Path "$PSScriptRoot\..\..")
if(!(Test-Path -LiteralPath '.qa\v3scan\db\trivy.db')) {throw 'Missing Trivy database'}
foreach($name in $Services) {
    $image = if($name -in 'frontend','worker','backend'){"sentinelhunt-demo-$name"}else{"sentinelhunt-demo-${name}:patched"}
    $archive="thap-test-$name-$([guid]::NewGuid().ToString('N')).tar"
    $path=Join-Path '.qa\v3scan' $archive
    if(Test-Path -LiteralPath $path){throw 'Prior temporary archive'}
    try {
        docker image save -o $path $image
        if($LASTEXITCODE){throw 'Image export failed'}
        $ErrorActionPreference='Continue'
        docker run --pull never --network none --rm -v "${pwd}/.qa/v3scan:/cache" aquasec/trivy:latest image --offline-scan --skip-db-update --skip-version-check --scanners vuln --no-progress --cache-dir /cache --input "/cache/$archive" --severity HIGH,CRITICAL --format json --output "/cache/$name.json" *> ".qa/scan-$name.log"
        $ErrorActionPreference='Stop'
        if($LASTEXITCODE){throw "Scan failed for $name"}
        $report=Get-Content ".qa/v3scan/$name.json" -Raw|ConvertFrom-Json
        $v=@($report.Results.Vulnerabilities|Where-Object {$_})
        Write-Output "$name $($v.Count) findings, $($report.Metadata.OS.Family) $($report.Metadata.OS.Name)"
    } finally {
        if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path}
    }
}
