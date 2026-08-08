"""
Importing this package registers every ORM model on Base.metadata.
Any code calling Base.metadata.create_all() must import app.models first
(or transitively, via `from app.models import *`) or tables will silently
not be created.
"""
from app.models.organization import Organization  # noqa: F401
from app.models.user import User, Role, ROLE_PERMISSIONS  # noqa: F401
from app.models.event import Event, DeadLetterEvent  # noqa: F401
from app.models.security import (  # noqa: F401
    DetectionRule,
    ThreatIndicator,
    Entity,
    EntityRelationship,
    AttackStory,
    InvestigationLead,
    AuditLogEntry,
    SanitizationAudit,
    CollectorStatus,
    HuntMemory,
    BaselineSnapshot,
)

from app.models.security import EmailOTP  # noqa: F401
