"""add user approval gate and organization scoping to hunt_memory/baseline_snapshots

Two independent tenant-isolation fixes bundled into one migration:

1. users.is_approved -- a user who signs up claiming an *existing*
   organization's name is created as an unapproved VIEWER (see
   app.api.auth_routes.signup_verify). Until an admin of that organization
   approves them, require_permission() rejects every action. Existing rows
   default to True so already-provisioned accounts are unaffected.

2. hunt_memory.organization_id / baseline_snapshots.organization_id -- these
   tables previously had no tenant scoping at all, so the /api/hunt-memory
   and /api/baseline/* endpoints could return one organization's analyst
   comments, investigation outcomes, and behavioral baselines to a different
   organization's users querying the same pattern_signature/entity_key.

Revision ID: b7d3e9a1f2c4
Revises: a1b2c3d4e5f6
Create Date: 2026-08-27 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = "b7d3e9a1f2c4"
down_revision = "a1b2c3d4e5f6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("is_approved", sa.Boolean(), nullable=False, server_default=sa.text("true")))

    op.add_column("hunt_memory", sa.Column("organization_id", sa.String(length=36), nullable=True))
    op.create_foreign_key(
        "fk_hunt_memory_organization_id", "hunt_memory", "organizations", ["organization_id"], ["id"],
    )
    op.create_index("ix_hunt_memory_organization_id", "hunt_memory", ["organization_id"], unique=False)

    op.add_column("baseline_snapshots", sa.Column("organization_id", sa.String(length=36), nullable=True))
    op.create_foreign_key(
        "fk_baseline_snapshots_organization_id", "baseline_snapshots", "organizations", ["organization_id"], ["id"],
    )
    op.create_index("ix_baseline_snapshots_organization_id", "baseline_snapshots", ["organization_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_baseline_snapshots_organization_id", table_name="baseline_snapshots")
    op.drop_constraint("fk_baseline_snapshots_organization_id", "baseline_snapshots", type_="foreignkey")
    op.drop_column("baseline_snapshots", "organization_id")

    op.drop_index("ix_hunt_memory_organization_id", table_name="hunt_memory")
    op.drop_constraint("fk_hunt_memory_organization_id", "hunt_memory", type_="foreignkey")
    op.drop_column("hunt_memory", "organization_id")

    op.drop_column("users", "is_approved")
