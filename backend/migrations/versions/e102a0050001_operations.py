"""Collector lifecycle, incident membership and versioned policy."""
import sqlalchemy as sa
from alembic import op

revision = "e102a0050001"
down_revision = "d659b1115a9a"


def org():
    return sa.Column("organization_id", sa.String(36), sa.ForeignKey("organizations.id"), nullable=False, index=True)


def identifier():
    return sa.Column("id", sa.String(36), primary_key=True)


def field(name, size):
    return sa.Column(name, sa.String(size), nullable=False)


def upgrade():
    op.add_column("events", sa.Column("metadata_v2", sa.JSON()))
    op.add_column("investigation_leads", sa.Column("incident_id", sa.String(36), index=True))
    op.add_column("investigation_leads", sa.Column("disposition", sa.String(16)))
    op.create_table("collector_credentials", identifier(), org(), field("source", 64), field("name", 80),
                    sa.Column("digest", sa.String(64), unique=True, nullable=False),
                    sa.Column("revoked", sa.Boolean(), nullable=False), sa.Column("heartbeat", sa.DateTime(timezone=True)),
                    sa.Column("stale", sa.Boolean(), nullable=False))
    op.create_table("notification_outbox", identifier(), org(), field("kind", 16), field("target", 36),
                    sa.Column("attempts", sa.Integer(), nullable=False),
                    sa.Column("due", sa.DateTime(timezone=True), server_default=sa.func.now(), index=True),
                    sa.Column("sent", sa.DateTime(timezone=True)))
    op.create_table("suppressions", identifier(), org(), field("owner",64), field("reason",256),
                    field("rule_id",64), field("host",64), field("command_digest",64),
                    sa.Column("expires",sa.DateTime(timezone=True),nullable=False),
                    sa.Column("created",sa.DateTime(timezone=True),server_default=sa.func.now()))
    op.create_table("rule_revisions", org(), field("rule_id",64), sa.Column("version",sa.Integer(),nullable=False),
                    sa.Column("snapshot",sa.JSON(),nullable=False), field("actor",64),
                    sa.Column("created",sa.DateTime(timezone=True),server_default=sa.func.now()),
                    sa.PrimaryKeyConstraint("organization_id","rule_id","version"))
    for col in ["process_name","file_hash_sha256","destination_ip_token","user_id_token"]:
        op.create_index("ix_lookup_"+col,"events",["organization_id",col,"original_timestamp"])
    op.create_index("ix_alert_order","investigation_leads",["organization_id","threat_score","last_seen","id"])


def downgrade():
    for col in ["process_name","file_hash_sha256","destination_ip_token","user_id_token"]:
        op.drop_index("ix_lookup_"+col,table_name="events")
    op.drop_index("ix_alert_order",table_name="investigation_leads")
    for table in ["rule_revisions","suppressions","notification_outbox","collector_credentials"]:
        op.drop_table(table)
    op.drop_column("investigation_leads","disposition")
    op.drop_column("investigation_leads","incident_id")
    op.drop_column("events","metadata_v2")
