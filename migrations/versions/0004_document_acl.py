"""Add optional document-level restrictions without changing existing grants."""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("documents", sa.Column("restricted", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_table(
        "document_grants",
        sa.Column("document_id", sa.String(), sa.ForeignKey("documents.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("principal_id", sa.String(), sa.ForeignKey("principals.id", ondelete="CASCADE"), primary_key=True),
    )


def downgrade():
    op.drop_table("document_grants")
    op.drop_column("documents", "restricted")
