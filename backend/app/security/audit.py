from sqlalchemy.orm import Session
from app.models.security import AuditLogEntry


def log_action(db: Session, actor: str | None, action: str, target: str | None = None, details: dict | None = None):
    from app.models.user import User
    org = db.query(User.organization_id).filter_by(username=actor).scalar() if actor else None
    db.add(AuditLogEntry(organization_id=org, actor=actor, action=action, target=target, details=details))
    db.commit()
