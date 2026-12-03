"""Add local credentials, revocable sessions and login rate limits."""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "auth_accounts",
        sa.Column("principal_id", sa.String(), sa.ForeignKey("principals.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("password_hash", sa.String(), nullable=False),
        sa.Column("operator_role", sa.String()),
    )
    op.create_table(
        "auth_sessions",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        sa.Column("principal_id", sa.String(), sa.ForeignKey("auth_accounts.principal_id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("expires_at", sa.Integer(), nullable=False),
    )
    op.create_index("ix_auth_sessions_principal_id", "auth_sessions", ["principal_id"])
    op.create_index("ix_auth_sessions_expires_at", "auth_sessions", ["expires_at"])
    op.create_table(
        "auth_login_limits",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("window", sa.Integer(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
    )


def downgrade():
    op.drop_table("auth_login_limits")
    op.drop_table("auth_sessions")
    op.drop_table("auth_accounts")
