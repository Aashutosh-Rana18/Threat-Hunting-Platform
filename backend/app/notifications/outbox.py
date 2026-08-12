"""Persistent at-least-once SMTP delivery and heartbeat watchdog."""
import logging
import time
from datetime import datetime, timezone, timedelta
from types import SimpleNamespace

from app.database.session import SessionLocal
from app.models.security import Notification, CollectorCredential, InvestigationLead
from app.notifications.email import notify_alert, settings


def check_collectors(db, now):
    stale = db.query(CollectorCredential).filter(
        CollectorCredential.revoked.is_(False), CollectorCredential.stale.is_(False),
        CollectorCredential.heartbeat < now - timedelta(seconds=75)).with_for_update(skip_locked=True)
    for key in stale:
        key.stale = True
        db.add(Notification(kind="stale", target=key.id, organization_id=key.organization_id))
    db.commit()


def deliver(db, now):
    row = db.query(Notification).filter(Notification.sent.is_(None), Notification.due <= now).order_by(
        Notification.due).with_for_update(skip_locked=True).first()
    if not row:
        return False
    if row.kind == "stale":
        lead = SimpleNamespace(organization_id=row.organization_id, priority="HIGH", id=row.target,
                               title="Collector heartbeat missing for 75 seconds", stale=True)
    else:
        lead = db.query(InvestigationLead).filter_by(organization_id=row.organization_id, id=row.target).first()
    row.attempts += 1
    if lead and notify_alert(db, lead):
        row.sent = now
    else:
        row.due = now + timedelta(seconds=min(3600, 2 ** min(row.attempts, 12)))
    db.commit()
    return True


def run():
    while True:
        try:
            with SessionLocal() as db:
                check_collectors(db, datetime.now(timezone.utc))
                if settings.SMTP_HOST and deliver(db, datetime.now(timezone.utc)):
                    continue
        except Exception as exc:
            logging.error("Outbox retry (%s)", type(exc).__name__)
        time.sleep(2)
