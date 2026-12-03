"""Add persistent masking rules and a queue for retired index points."""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("documents", sa.Column("withdrawn", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.execute("UPDATE documents SET withdrawn = TRUE WHERE published_version IS NULL")
    config = op.create_table(
        "mask_config",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("overrides", sa.JSON(), nullable=False),
    )
    op.bulk_insert(config, [{"id": 1, "revision": 0, "overrides": {}}])
    op.create_table(
        "retired_index_versions",
        sa.Column("version_id", sa.String(), sa.ForeignKey("versions.id"), primary_key=True),
    )


def downgrade():
    op.drop_table("retired_index_versions")
    op.drop_table("mask_config")
    op.drop_column("documents", "withdrawn")
