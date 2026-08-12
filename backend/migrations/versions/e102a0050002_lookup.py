"""Tenant event history, alert queues and search."""
from alembic import op

revision="e102a0050002"
down_revision="e102a0050001"

INDEXES = [
    ("events","ix_event_org_host_time",["organization_id","host_id","original_timestamp"]),
    ("events","ix_event_org_host_user",["organization_id","host_id","user_id_token","original_timestamp"]),
    ("events","ix_event_org_host_process",["organization_id","host_id","process_name","ingestion_timestamp"]),
    ("events","ix_event_org_ingest",["organization_id","ingestion_timestamp"]),
    ("investigation_leads","ix_lead_queue",["organization_id","incident_id","last_seen","id"]),
]

def upgrade():
    for table,name,keys in INDEXES:
        op.create_index(name,table,keys)

def downgrade():
    for table,name,keys in reversed(INDEXES):
        op.drop_index(name,table_name=table)
