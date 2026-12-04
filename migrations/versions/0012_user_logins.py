"""Separate editable user logins from stable principal IDs."""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("principals", sa.Column("username", sa.String(128), nullable=True))
    op.execute("UPDATE principals SET username = id WHERE kind = 'user' AND length(id) <= 128")
    op.create_unique_constraint("uq_principals_username", "principals", ["username"])


def downgrade():
    op.drop_constraint("uq_principals_username", "principals", type_="unique")
    op.drop_column("principals", "username")
