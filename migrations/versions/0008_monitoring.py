"""Add answer feedback and index audit event time."""

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade():
    op.create_index("ix_audit_events_time", "audit_events", ["time"])
    op.create_table(
        "answer_feedback",
        sa.Column("audit_id", sa.Integer(), sa.ForeignKey("audit_events.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("helpful", sa.Boolean(), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )


def downgrade():
    op.drop_table("answer_feedback")
    op.drop_index("ix_audit_events_time", table_name="audit_events")
