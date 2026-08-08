import logging

from sqlalchemy.orm import Session

from app.models.organization import Organization
from app.models.user import User

logger = logging.getLogger("thap.org_bootstrap")

DEFAULT_ORG_NAME = "Default Organization"


def ensure_default_organization(db: Session) -> Organization:
    org = db.query(Organization).filter(Organization.name == DEFAULT_ORG_NAME).first()
    if not org:
        org = Organization(name=DEFAULT_ORG_NAME)
        db.add(org)
        db.commit()
        db.refresh(org)
        logger.info("Created '%s' (id=%s)", DEFAULT_ORG_NAME, org.id)
    return org


def backfill_users_without_organization(db: Session) -> int:
    default_org = ensure_default_organization(db)
    orphaned = db.query(User).filter(User.organization_id.is_(None)).all()
    for user in orphaned:
        user.organization_id = default_org.id
    if orphaned:
        db.commit()
        logger.info("Backfilled %d user(s) into '%s'", len(orphaned), DEFAULT_ORG_NAME)
    return len(orphaned)