from sqlalchemy.orm import Session
from app.models.security import AuditLogEntry


def log_action(db: Session, actor: str | None, action: str, target: str | None = None, details: dict | None = None):
    db.add(AuditLogEntry(actor=actor, action=action, target=target, details=details))
    db.commit()
