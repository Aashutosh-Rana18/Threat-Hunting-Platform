"""sync organizations, multi-tenancy, MFA, and email OTP into migration history

These changes were previously applied by hand with manual ALTER TABLE / CREATE
TABLE statements run directly against the running database. That meant a fresh
database built from `alembic upgrade head` alone was missing the organizations
table, every organization_id column, and the MFA columns on users -- the app
would crash on startup against a clean database. This migration captures that
already-applied schema so `alembic upgrade head` alone is sufficient again.

Revision ID: fc1f4f38cbeb
Revises: 6ccb59f7e329
Create Date: 2026-07-30 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'fc1f4f38cbeb'
down_revision: Union[str, None] = '6ccb59f7e329'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


ORG_SCOPED_TABLES = ["users", "events", "threat_indicators", "entities", "attack_stories", "investigation_leads"]


def upgrade() -> None:
    op.create_table(
        'organizations',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('ingest_key_hash', sa.String(length=128), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('name'),
    )

    op.create_table(
        'email_otps',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('email', sa.String(length=255), nullable=False),
        sa.Column('code_hash', sa.String(length=128), nullable=False),
        sa.Column('purpose', sa.String(length=20), nullable=False),
        sa.Column('payload', sa.JSON(), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('attempts', sa.Integer(), nullable=True),
        sa.Column('used', sa.Boolean(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_email_otps_email'), 'email_otps', ['email'], unique=False)

    op.add_column('users', sa.Column('mfa_secret', sa.String(length=64), nullable=True))
    op.add_column('users', sa.Column('mfa_enabled', sa.Boolean(), nullable=False, server_default=sa.text('false')))

    for table in ORG_SCOPED_TABLES:
        op.add_column(table, sa.Column('organization_id', sa.String(length=36), nullable=True))
        op.create_foreign_key(
            f'fk_{table}_organization_id', table, 'organizations', ['organization_id'], ['id'],
        )
        op.create_index(f'ix_{table}_organization_id', table, ['organization_id'], unique=False)


def downgrade() -> None:
    for table in ORG_SCOPED_TABLES:
        op.drop_index(f'ix_{table}_organization_id', table_name=table)
        op.drop_constraint(f'fk_{table}_organization_id', table, type_='foreignkey')
        op.drop_column(table, 'organization_id')

    op.drop_column('users', 'mfa_enabled')
    op.drop_column('users', 'mfa_secret')

    op.drop_index(op.f('ix_email_otps_email'), table_name='email_otps')
    op.drop_table('email_otps')

    op.drop_table('organizations')