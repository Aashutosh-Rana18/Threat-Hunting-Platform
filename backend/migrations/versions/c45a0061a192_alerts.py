"""Tenant settings, evidence references and flow scoring."""
from alembic import op
import sqlalchemy as sa

revision = "c45a0061a192"
down_revision = "b7d3e9a1f2c4"
tables = ["audit_log", "sanitization_audit", "entity_relationships", "dead_letter_events", "collector_status"]


def upgrade():
    for table in tables:
        op.add_column(table, sa.Column("organization_id", sa.String(36), sa.ForeignKey("organizations.id"), index=table != "collector_status"))
    for table in ["sanitization_audit", "entity_relationships"]:
        op.execute(f"UPDATE {table} x SET organization_id=e.organization_id FROM events e WHERE e.id=x.event_id")
    op.execute("UPDATE audit_log a SET organization_id=u.organization_id FROM users u WHERE u.username=a.actor")
    if op.get_bind().scalar(sa.text("SELECT count(*) FROM collector_status")):
        op.execute("UPDATE collector_status SET organization_id=(SELECT id FROM organizations WHERE name='Default Organization')")
    op.drop_constraint("collector_status_pkey", "collector_status", type_="primary")
    op.create_primary_key("collector_status_pkey", "collector_status", ["organization_id", "id"])
    op.create_table("rule_overrides",
        sa.Column("organization_id", sa.String(36), sa.ForeignKey("organizations.id"), primary_key=True),
        sa.Column("rule_id", sa.String(64), sa.ForeignKey("detection_rules.id"), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("threshold", sa.Integer()), sa.Column("window_seconds", sa.Integer()))
    op.add_column("investigation_leads", sa.Column("detection_key", sa.String(160), index=True))
    op.add_column("investigation_leads", sa.Column("event_ids", sa.JSON()))
    op.create_index("uq_open_detection", "investigation_leads", ["organization_id", "detection_key"],
                    unique=True, postgresql_where=sa.text("status <> 'CLOSED'"))
    op.add_column("events", sa.Column("score_reasons", sa.JSON()))
    op.add_column("events", sa.Column("flow_model", sa.String(64)))
    op.create_index("ix_event_window", "events", ["organization_id", "host_id", "original_timestamp"])


def downgrade():
    op.drop_index("ix_event_window", table_name="events")
    op.drop_column("events", "flow_model")
    op.drop_column("events", "score_reasons")
    op.drop_index("uq_open_detection", table_name="investigation_leads")
    op.drop_column("investigation_leads", "event_ids")
    op.drop_column("investigation_leads", "detection_key")
    op.drop_table("rule_overrides")
    op.drop_constraint("collector_status_pkey", "collector_status", type_="primary")
    op.create_primary_key("collector_status_pkey", "collector_status", ["id"])
    for table in tables:
        op.drop_column(table, "organization_id")
