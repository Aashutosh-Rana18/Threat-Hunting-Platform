if (-not $env:THAP_API_URL) { $env:THAP_API_URL = "http://localhost:8000" }
if (-not $env:THAP_INGEST_KEY) { throw "Set THAP_INGEST_KEY before running this script." }
if (-not $env:THAP_POLL_INTERVAL) { $env:THAP_POLL_INTERVAL = "3" }
Set-Location $PSScriptRoot
python psutil_agent.py *>> "$PSScriptRoot\agent.log"
