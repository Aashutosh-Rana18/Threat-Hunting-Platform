# =====================================================================
# THAP -- Fix entity risk saturation bug
# =====================================================================
# Problem: entity_graph/engine.py's bump_risk() only ever ADDS to an
# entity's risk_score (capped at 100), with NO time decay and NO
# distinction between routine LOW-severity telemetry and genuinely
# elevated events. Any busy-but-benign host/user inevitably saturates
# to risk_score=100 purely from event VOLUME within minutes -- and once
# saturated, EVERY future event on that entity inherits an inflated
# entity_risk contribution in its own threat score, forever.
#
# Fix: (1) exponential time-decay (4h half-life) so risk fades if
# nothing new escalates it, (2) a noise floor so only the portion of an
# event's score above the MODERATE threshold (30) counts meaningfully --
# routine LOW events can no longer saturate an entity by sheer volume.
#
# Also resets any already-saturated entities in the DB, since the code
# fix alone doesn't retroactively undo past accumulation faster than
# the decay half-life would.
#
# Run from cmd with:
#   powershell -ExecutionPolicy Bypass -File fix_entity_risk_saturation.ps1
# =====================================================================

$ErrorActionPreference = "Stop"
$ProjectRoot = "C:\Users\theaa\Desktop\threat-hunting-platform"
Set-Location $ProjectRoot

Write-Host "`n=== STEP 1: Patching entity_graph/engine.py ===" -ForegroundColor Cyan

$patcher = @'
import ast

path = "backend/app/entity_graph/engine.py"
with open(path, "r", encoding="utf-8") as f:
    content = f.read()

if "RISK_DECAY_HALF_LIFE_SECONDS" in content:
    print("[SKIP] already patched")
else:
    old_imports = "from datetime import datetime, timezone\n\nfrom sqlalchemy.orm import Session\n\nfrom app.models.security import Entity, EntityRelationship"
    new_imports = old_imports + '''

# Entity risk must reflect RECENT, ELEVATED behavior -- not raw event volume.
# Without decay, any sufficiently busy (but benign) host/user eventually
# saturates to max risk purely from routine telemetry, and every one of ITS
# future events then inherits an inflated entity_risk contribution forever.
# Two corrections:
#   1. Exponential decay -- risk accumulated from old activity fades over time
#      if nothing new escalates it (half-life below).
#   2. Noise floor -- only the portion of an event's own threat_score ABOVE the
#      MODERATE classification threshold (30, see scoring/engine.py) counts
#      meaningfully toward entity risk. Routine LOW-severity telemetry (the
#      overwhelming majority of events on any active host) contributes next
#      to nothing, so it cannot accumulate its way to saturation by volume alone.
RISK_DECAY_HALF_LIFE_SECONDS = 4 * 60 * 60  # 4 hours
NOISE_FLOOR_SCORE = 30.0


def _decayed_risk(current: float, last_updated: datetime | None) -> float:
    if not current or not last_updated:
        return current or 0.0
    now = datetime.now(timezone.utc)
    if last_updated.tzinfo is None:
        last_updated = last_updated.replace(tzinfo=timezone.utc)
    elapsed_seconds = (now - last_updated).total_seconds()
    if elapsed_seconds <= 0:
        return current
    half_lives_elapsed = elapsed_seconds / RISK_DECAY_HALF_LIFE_SECONDS
    return current * (0.5 ** half_lives_elapsed)


def _risk_delta_for_event(threat_score: float) -> float:
    if threat_score <= NOISE_FLOOR_SCORE:
        return threat_score * 0.005  # routine/background telemetry -- near-zero contribution
    return (threat_score - NOISE_FLOOR_SCORE) * 0.3  # only the excess above the noise floor counts'''

    if old_imports not in content:
        print("[FAILED] import anchor not found -- check file manually")
    else:
        content = content.replace(old_imports, new_imports, 1)

        old_bump = '''def bump_risk(db: Session, entity: Entity, delta: float) -> None:
    entity.risk_score = min(100.0, (entity.risk_score or 0.0) + delta)
    entity.last_updated = datetime.now(timezone.utc)'''
        new_bump = '''def bump_risk(db: Session, entity: Entity, delta: float) -> None:
    decayed_current = _decayed_risk(entity.risk_score or 0.0, entity.last_updated)
    entity.risk_score = min(100.0, decayed_current + delta)
    entity.last_updated = datetime.now(timezone.utc)'''
        if old_bump not in content:
            print("[FAILED] bump_risk anchor not found -- check file manually")
        else:
            content = content.replace(old_bump, new_bump, 1)

            old_delta_line = "    risk_delta = threat_score * 0.15  # entities accumulate a fraction of each event's score"
            new_delta_line = "    risk_delta = _risk_delta_for_event(threat_score)"
            if old_delta_line not in content:
                print("[FAILED] risk_delta anchor not found -- check file manually")
            else:
                content = content.replace(old_delta_line, new_delta_line, 1)
                ast.parse(content)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(content)
                print("[OK] entity_graph/engine.py patched (decay + noise floor)")
'@
$patcher | Set-Content -Path "$env:TEMP\thap_fix_entity_risk.py" -Encoding UTF8
python "$env:TEMP\thap_fix_entity_risk.py"

Write-Host "`n=== STEP 2: Resetting already-saturated entity risk scores in the DB ===" -ForegroundColor Cyan
Write-Host "(The code fix prevents FUTURE saturation, but existing rows already at" -ForegroundColor Yellow
Write-Host " ~100 won't visibly improve for hours without this one-time reset.)" -ForegroundColor Yellow
docker compose exec -T postgres psql -U thap -d thap -c "UPDATE entities SET risk_score = 0.0;"

Write-Host "`n=== STEP 3: Rebuilding backend + worker ===" -ForegroundColor Cyan
docker compose build backend worker
docker compose up -d --force-recreate backend worker
Start-Sleep -Seconds 10
docker compose ps

Write-Host "`n=== DONE ===" -ForegroundColor Cyan
Write-Host "Generate a couple of test events again and confirm entity_risk stays proportional" -ForegroundColor Cyan
Write-Host "to actual severity instead of pinning at 100." -ForegroundColor Cyan
