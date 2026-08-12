import enum
import uuid

from sqlalchemy import Column, String, Boolean, DateTime, Enum, ForeignKey
from sqlalchemy.sql import func

from app.database.session import Base


class Role(str, enum.Enum):
    ADMIN = "ADMIN"
    THREAT_HUNTER = "THREAT_HUNTER"
    SOC_ANALYST = "SOC_ANALYST"
    VIEWER = "VIEWER"


class User(Base):
    __tablename__ = "users"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    hashed_password = Column(String(255), nullable=False)
    role = Column(Enum(Role), nullable=False, default=Role.VIEWER)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    mfa_secret = Column(String(64), nullable=True)
    mfa_enabled = Column(Boolean, default=False, nullable=False)
    organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=True, index=True)
    # False only for users who self-enrolled into an *existing* organization via
    # /api/auth/signup (see signup_verify) -- until an existing admin of that
    # org approves them, they authenticate fine but have zero permissions.
    # Everyone else (an org's first user/admin, or anyone created directly by
    # an admin via /api/auth/register) is approved immediately.
    is_approved = Column(Boolean, default=True, nullable=False)




# Permission matrix — used by RBAC dependency, not hardcoded per-route
ROLE_PERMISSIONS = {
    Role.VIEWER: {"read_dashboard"},
    Role.SOC_ANALYST: {"read_dashboard", "manage_investigations", "update_lead_status", "add_notes"},
    Role.THREAT_HUNTER: {
        "ingest_events",
        "read_dashboard", "manage_investigations", "update_lead_status", "add_notes",
        "run_hunts", "query_builder",
    },
    Role.ADMIN: {
        "ingest_events",
        "read_dashboard", "manage_investigations", "update_lead_status", "add_notes",
        "run_hunts", "query_builder", "manage_users", "manage_connectors",
        "manage_detection_rules", "manage_settings",
    },
}

