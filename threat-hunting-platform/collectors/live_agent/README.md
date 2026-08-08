# THAP Live Telemetry Agents

Two collectors, pick one:

| Agent | Requires | Gives you |
|---|---|---|
| `psutil_agent.py` | Nothing extra — just `pip install` | Real process starts + network connections from your machine, working in 2 minutes |
| `sysmon_agent.py` | Sysmon already installed (Windows, admin rights) | Richer telemetry: full command lines, parent-child chains, matches what real EDR products see |

Start with `psutil_agent.py` — it needs no driver install and proves LIVE mode end-to-end immediately. Add `sysmon_agent.py` later if you want deeper fidelity.

---

## 1. Set DATA_MODE to LIVE on the backend

In your `.env` (same one `docker compose` reads):

```
DATA_MODE=LIVE
```

Restart the backend/worker (`docker compose up -d --build` if using Docker) so the dashboard stops labeling everything LAB.

## 2. Create a collector ingest key

This lets the agent authenticate without ever storing a user's password. In `.env`:

```
COLLECTOR_INGEST_KEY=<any long random string, e.g. output of: openssl rand -hex 24>
```

Restart the backend again so it picks up the new key.

## 3. Run the psutil agent (quickest path)

On the Windows machine you want to monitor (can be the same machine running Docker):

```powershell
cd collectors\live_agent
pip install -r requirements.txt

$env:THAP_API_URL = "http://localhost:8000"
$env:THAP_INGEST_KEY = "<the same value you put in COLLECTOR_INGEST_KEY>"

python psutil_agent.py
```

You should see log lines like:
```
2026-07-20 ... agent INFO THAP Process Monitor Agent starting — host=DESKTOP-XXXX api=http://localhost:8000
2026-07-20 ... agent INFO Sent 4 events -> accepted=4 failed=0
```

Open the dashboard (`http://localhost:5173`) — within ~10 seconds you'll see real events with your actual hostname (pseudonymized, e.g. `HOST_A1B2C3D4`) and real process names (`chrome.exe`, `explorer.exe`, whatever's actually running) flowing into Live Threat Stream. Open a new PowerShell window or launch an app — a fresh process shows up on the next poll cycle.

**System Health** page will now show `process_monitor` as `CONNECTED` — and will honestly flip to `DEGRADED` if you stop the agent and don't restart it within 2 minutes (`COLLECTOR_STALE_THRESHOLD_SECONDS` in `.env`).

## 4. (Optional) Run the Sysmon agent for richer telemetry

1. Install Sysmon yourself first (this repo never installs kernel drivers for you):
   ```powershell
   # download from https://learn.microsoft.com/sysinternals/downloads/sysmon
   sysmon64.exe -accepteula -i
   ```
2. Run the agent **as Administrator** (reading the Sysmon event log requires it):
   ```powershell
   cd collectors\live_agent
   $env:THAP_API_URL = "http://localhost:8000"
   $env:THAP_INGEST_KEY = "<same key>"
   python sysmon_agent.py
   ```

Now `process_command_line_sanitized` on events will show full real command lines (secrets still get redacted server-side by `SanitizationEngine`, same as always), and parent-child process relationships will populate — this is what feeds `RULE-PROC-001` (suspicious parent-child) and `RULE-PS-001` (encoded PowerShell) for real, not synthetic, detections.

## 5. Auto-start at logon + remote Start/Stop from the dashboard

You don't have to manually run `python psutil_agent.py` (or `sysmon_agent.py`) every time you reboot. `install_autostart.ps1` registers it as a Windows Scheduled Task that starts hidden (no console window) at your next logon:

```powershell
cd collectors\live_agent
$env:THAP_INGEST_KEY = "<your COLLECTOR_INGEST_KEY>"
.\install_autostart.ps1 -Agent psutil     # or: -Agent sysmon (run this one as Administrator)
```

Important boundary to understand: no website can reach across the internet and launch a process on your machine for the first time — that's a hard security limit of every browser/OS, not something this platform chooses to restrict. What `install_autostart.ps1` gives you is the agent quietly running in the background from the moment you log in. From there, the **System Health** page in the dashboard has a **Start/Stop** button per collector — clicking it flips a remote switch the already-running agent checks before each poll cycle, so from your point of view it behaves exactly like a real "engine on/off" control, without needing dashboard access to your machine.

To remove the scheduled task later:
```powershell
Unregister-ScheduledTask -TaskName "THAP-Agent-psutil" -Confirm:$false
```

## Notes on what's "real" here

- Hostnames and usernames from your machine ARE genuinely real — they get pseudonymized (HMAC-tokenized) by the backend on ingest, same as any other collector. You'll see `HOST_xxxxx` / `USER_xxxxx` in the UI, which is correct behavior, not a placeholder.
- The threat scores, detections, and correlations are computed by the same engines regardless of source — nothing is faked or specially handled for `process_monitor` vs `sysmon` vs `lab-generator`.
- Everyday processes on your machine (`chrome.exe`, `explorer.exe`) will mostly score LOW — that's correct, they're not attacks. To see interesting detections fire on real telemetry, try running something like `powershell -enc <base64>` yourself (a completely standard, harmless PowerShell encoded-command invocation) and watch `RULE-PS-001` fire on it in the Live Threat Stream.
