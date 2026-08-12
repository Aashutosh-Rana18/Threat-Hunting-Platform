"""Align existing leads and their explanations with four severity bands."""
from alembic import op

revision = "d659b1115a9a"
down_revision = "c45a0061a192"


def upgrade():
    op.execute("UPDATE investigation_leads SET status='ACKNOWLEDGED' WHERE status='TRIAGED'")
    op.execute("""
        UPDATE investigation_leads SET priority='MEDIUM', threat_score=greatest(threat_score,50),
        threat_score_explanation=CASE WHEN threat_score<50 THEN
            (coalesce(nullif(threat_score_explanation::jsonb,'null'::jsonb),'[]'::jsonb)
             || jsonb_build_array(jsonb_build_object('label','Medium minimum','points',50-threat_score)))::json
            ELSE threat_score_explanation END
        WHERE priority IN ('MODERATE','SUSPICIOUS','MEDIUM')
    """)


def downgrade():
    op.execute("UPDATE investigation_leads SET status='TRIAGED' WHERE status='ACKNOWLEDGED'")
    op.execute("UPDATE investigation_leads SET priority='SUSPICIOUS' WHERE priority='MEDIUM'")
