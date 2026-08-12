# Prepare images locally. This script never creates a listener, service or firewall rule.
[CmdletBinding()]
param([ValidateSet('QA','Production')][string]$Target='QA',[switch]$Build)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$qa=$Target -eq 'QA'
$config=if ($qa) {'.qa/test.env'} else {'.env'}
if (!(Test-Path -LiteralPath $config)) {throw "Missing $config. This installer never overwrites credentials."}
$overlay=if ($qa) {'compose.test.yml'} else {'compose.production.yml'}
$project=if ($qa) {'sentinelhunt-demo'} else {'thapproduction'}
$dc=@('compose','-p',$project,'--env-file',$config,'-f','docker-compose.yml','-f',$overlay)
docker @dc config --quiet
if($LASTEXITCODE){throw 'Compose validation failed'}
if($Build) {
    docker @dc build backend worker frontend
    if($LASTEXITCODE){throw 'Image build failed'}
}
Write-Output "$Target configuration validated. No services or listeners started."
