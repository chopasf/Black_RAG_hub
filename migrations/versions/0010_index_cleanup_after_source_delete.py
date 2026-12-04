"""Keep Qdrant cleanup jobs after their PostgreSQL versions are deleted."""

from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade():
    op.drop_constraint("retired_index_versions_version_id_fkey", "retired_index_versions", type_="foreignkey")


def downgrade():
    op.create_foreign_key(
        "retired_index_versions_version_id_fkey", "retired_index_versions", "versions",
        ["version_id"], ["id"],
    )
