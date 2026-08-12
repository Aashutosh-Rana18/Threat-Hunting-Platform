"""Run the v2 RDP scenario with its specified severity, restoring tenant settings."""
from lab import *

def current():
    row = next(r for r in call("GET","/rules") if r["rule_id"]=="RULE-RDP")
    return {k:row[k] for k in ("enabled","severity","window_seconds","threshold")}

before = current()
expected = dict(before, severity="MEDIUM",enabled=True)
try:
    if before != expected:
        call("PATCH","/rules/RULE-RDP",json=expected)
    subprocess.run([sys.executable,"backend/scripts/simulate.py"],check=True)
finally:
    if before != expected and current()==expected:
        call("PATCH","/rules/RULE-RDP",json=before)
    assert current()==before
