"""Grant groups permission to use specific agents in browser chat."""

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "chat_agent_groups",
        sa.Column("agent_id", sa.String(), sa.ForeignKey("principals.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("group_id", sa.String(), sa.ForeignKey("access_groups.id", ondelete="CASCADE"), primary_key=True),
    )


def downgrade():
    op.drop_table("chat_agent_groups")
