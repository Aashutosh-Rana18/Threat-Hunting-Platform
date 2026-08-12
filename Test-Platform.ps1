# Run from the repository root in PowerShell. Never loads or changes the real .env.
param([ValidateSet('Start','Test','Demo','Account','Stop')][string]$Action = 'Test')
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$lab = '.qa/test.env'
if (!(Test-Path -LiteralPath $lab)) {
    New-Item -ItemType Directory -Path '.qa' -Force | Out-Null
    $keys = 'POSTGRES_PASSWORD','JWT_SECRET_KEY','PSEUDONYMIZATION_HMAC_KEY','COLLECTOR_INGEST_KEY'
    $lines = foreach ($key in $keys) {
        $bytes = New-Object byte[] 32
        $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $generator.GetBytes($bytes) } finally { $generator.Dispose() }
        "$key=$([BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant())"
    }
    $lines += 'POSTGRES_DB=thap_test','SMTP_HOST=mailpit','SMTP_PORT=1025','SMTP_USE_TLS=false','SMTP_FROM=alerts@example.test'
    Set-Content -LiteralPath $lab -Value $lines -Encoding ascii
}
$compose = @('compose','-p','sentinelhunt-demo','--env-file',$lab,'-f','docker-compose.yml','-f','compose.test.yml')
# Avoid inheriting production settings from the caller's shell.
$environment = [Environment]::GetEnvironmentVariables()
try {
    $names = [regex]::Matches((Get-Content -Raw docker-compose.yml),'\$\{([A-Z0-9_]+)') |
        ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name,$null,'Process') }
    if ($Action -eq 'Stop') {
        # Docker sends progress to stderr even on a successful stop.
        $ErrorActionPreference = 'Continue'
        docker @compose stop
        $ErrorActionPreference = 'Stop'
        if ($LASTEXITCODE) { throw 'Test deployment did not stop' }
        return
    }
    if ($Action -in 'Start','Test') {
        # Windows PowerShell can treat redirected Docker progress on stderr as errors.
        $ErrorActionPreference = 'Continue'
        docker @compose up -d --build --wait postgres redis mailpit backend worker frontend
        $ErrorActionPreference = 'Stop'
        if ($LASTEXITCODE) { throw 'Test deployment failed' }
    }
    $env:THAP_API_URL = 'http://127.0.0.1:38000'
    $api = "$env:THAP_API_URL/api"
    if ((Invoke-RestMethod "$api/health").status -ne 'ok') { throw 'Test API unavailable' }
    if ($Action -eq 'Start') { return }
    $env:THAP_TOKEN = (docker @compose exec -T backend python make_test_token.py | Select-Object -Last 1)
    if ($LASTEXITCODE -or !$env:THAP_TOKEN) { throw 'Could not provision test identity' }
    $env:THAP_INGEST_KEY = ((Get-Content $lab | Where-Object {$_ -like 'COLLECTOR_INGEST_KEY=*'}) -split '=',2)[1]
    if ($Action -eq 'Account') {
        $user = Read-Host 'Choose a new lab username'
        $password = Read-Host 'Choose a lab password (8 or more characters)' -AsSecureString
        $credential = New-Object System.Management.Automation.PSCredential($user,$password)
        $body = @{ username=$user; password=$credential.GetNetworkCredential().Password; email="$user@example.test"; role='ADMIN' } | ConvertTo-Json
        Invoke-RestMethod -Method Post "$api/auth/register" -ContentType 'application/json' -Headers @{ Authorization="Bearer $env:THAP_TOKEN" } -Body $body | Out-Null
        Write-Output 'Sign in at http://localhost:35173 and retrieve the local code from http://127.0.0.1:38025'
    } elseif ($Action -eq 'Test') {
        python backend/test_realtime.py
        if ($LASTEXITCODE) { throw 'Real-time checks failed' }
    } else {
        python tests/real_world/scenario.py
        if ($LASTEXITCODE) { throw 'Demo failed' }
    }
} finally {
    foreach ($name in ($names + @('THAP_API_URL','THAP_TOKEN','THAP_INGEST_KEY'))) {
        [Environment]::SetEnvironmentVariable($name,$environment[$name],'Process')
    }
}
