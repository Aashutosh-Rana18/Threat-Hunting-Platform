"""Cover the hot 24-hour count and host history queries."""
from alembic import op
import sqlalchemy as sa

revision = "e102a0050003"
down_revision = "e102a0050002"


def upgrade():
    op.create_index("ix_event_baseline", "events", ["organization_id", "ingestion_timestamp"],
                    postgresql_include=["process_name"], postgresql_where=sa.text("process_name IS NOT NULL"))
    op.create_index("ix_event_recent_activity", "events",
                    ["organization_id", "host_id", "user_id_token", "original_timestamp"],
                    postgresql_include=["process_name","destination_ip_token"])
    op.drop_index("ix_event_org_host_user", table_name="events")


def downgrade():
    op.create_index("ix_event_org_host_user", "events",
                    ["organization_id", "host_id", "user_id_token", "original_timestamp"])
    op.drop_index("ix_event_recent_activity", table_name="events")
    op.drop_index("ix_event_baseline", table_name="events")
