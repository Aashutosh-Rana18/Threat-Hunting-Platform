import uuid

from sqlalchemy import Column, String, DateTime
from sqlalchemy.sql import func

from app.database.session import Base


class Organization(Base):
    """
    A tenant boundary. Every user belongs to exactly one organization.
    In later steps, every data table (events, leads, entities, etc.) will
    carry an organization_id so one company's telemetry can never be
    queried by another company's users.
    """
    __tablename__ = "organizations"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(128), nullable=False, unique=True)
    # Per-organization machine-to-machine ingest key (hashed), so each
    # company's telemetry agents can be told apart from another's without
    # sharing one global secret across every tenant.
    ingest_key_hash = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())